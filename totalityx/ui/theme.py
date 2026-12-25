"""Dark themes, interface fonts and generated stylesheet for totalityX."""
from __future__ import annotations

from PySide6.QtGui import QColor, QFont, QFontDatabase, QPalette
from PySide6.QtWidgets import QApplication

from ..core import paths
from ..core.config import (
    DEFAULT_FONT_FAMILY, DEFAULT_FONT_SIZE, DEFAULT_THEME, FONT_SIZES, THEME_IDS,
    normalize_font_family, normalize_font_size,
)

ACCENTS = {
    "violet": "#7c5cff",
    "cyan": "#06b6d4",
    "green": "#10b981",
    "orange": "#f97316",
    "red": "#ef4444",
}
ACCENT_LABELS = {
    "violet": "Фиолетовый",
    "cyan": "Голубой",
    "green": "Зелёный",
    "orange": "Оранжевый",
    "red": "Красный",
}


def _rgba(hex_color: str, alpha_pct: int) -> str:
    c = QColor(hex_color)
    return f"rgba({c.red()}, {c.green()}, {c.blue()}, {alpha_pct}%)"


def _mix(hex_a: str, hex_b: str, t: float) -> str:
    a, b = QColor(hex_a), QColor(hex_b)
    r = int(a.red() + (b.red() - a.red()) * t)
    g = int(a.green() + (b.green() - a.green()) * t)
    bl = int(a.blue() + (b.blue() - a.blue()) * t)
    return f"#{r:02x}{g:02x}{bl:02x}"


# Base colours of every dark theme. Everything else (hover states, chips, scrollbars, menus,
# tables...) is derived from these by `derive_palette`, so all themes stay coherent.
THEMES: dict[str, dict] = {
    "graphite": {
        "label": "Графит",
        "description": "Стандартная тёмная тема: глубокий сине-чёрный фон и мягкие контрасты.",
        "colors": {
            "bg": "#0d0f14", "bg_sidebar": "#090b0f", "bg_card": "#131720", "bg_card_alt": "#171c27",
            "bg_input": "#0e121a", "border": "#222838", "border_soft": "#1a1f2c",
            "text": "#e8ebf2", "text_muted": "#8b94aa", "text_dim": "#5f6880",
            "success": "#22c55e", "warning": "#f59e0b", "danger": "#ef4444", "info": "#38bdf8",
        },
    },
    "midnight": {
        "label": "Полночь",
        "description": "Глубокий синий фон, холодные синие поверхности и рамки.",
        "colors": {
            "bg": "#070c18", "bg_sidebar": "#040812", "bg_card": "#0c1527", "bg_card_alt": "#111d34",
            "bg_input": "#081122", "border": "#1c3054", "border_soft": "#12213b",
            "text": "#e6eefc", "text_muted": "#8199c2", "text_dim": "#566f99",
            "success": "#22c55e", "warning": "#f59e0b", "danger": "#ef4444", "info": "#38bdf8",
        },
    },
    "obsidian": {
        "label": "Обсидиан",
        "description": "Нейтральная почти чёрная тема без синего оттенка.",
        "colors": {
            "bg": "#0a0a0b", "bg_sidebar": "#050506", "bg_card": "#121214", "bg_card_alt": "#19191d",
            "bg_input": "#0c0c0e", "border": "#28282f", "border_soft": "#1b1b20",
            "text": "#ededf0", "text_muted": "#9b9ba6", "text_dim": "#696974",
            "success": "#22c55e", "warning": "#f59e0b", "danger": "#ef4444", "info": "#38bdf8",
        },
    },
    "crimson": {
        "label": "Багровая",
        "description": "Тёмный уголь с винно-красным оттенком — в тон щиту totalityX.",
        "colors": {
            "bg": "#120b0c", "bg_sidebar": "#0c0708", "bg_card": "#1b1114", "bg_card_alt": "#23161a",
            "bg_input": "#140c0e", "border": "#3b2228", "border_soft": "#29171c",
            "text": "#f6eaec", "text_muted": "#b89aa0", "text_dim": "#84646b",
            "success": "#22c55e", "warning": "#f59e0b", "danger": "#ef4444", "info": "#38bdf8",
        },
    },
    "emerald": {
        "label": "Изумруд",
        "description": "Тёмный хвойный фон с зеленоватыми поверхностями и рамками.",
        "colors": {
            "bg": "#081210", "bg_sidebar": "#050d0b", "bg_card": "#0f1c19", "bg_card_alt": "#152621",
            "bg_input": "#0a1613", "border": "#1f3b33", "border_soft": "#152a24",
            "text": "#e6f3ef", "text_muted": "#8aa9a0", "text_dim": "#5c7c73",
            "success": "#22c55e", "warning": "#f59e0b", "danger": "#ef4444", "info": "#38bdf8",
        },
    },
    "amethyst": {
        "label": "Аметист",
        "description": "Тёмно-фиолетовые сумерки с мягким пурпурным подтоном.",
        "colors": {
            "bg": "#0f0c19", "bg_sidebar": "#0a0713", "bg_card": "#161226", "bg_card_alt": "#1e1932",
            "bg_input": "#110e1e", "border": "#2d2449", "border_soft": "#201a35",
            "text": "#efeafb", "text_muted": "#a297c2", "text_dim": "#6f6590",
            "success": "#22c55e", "warning": "#f59e0b", "danger": "#ef4444", "info": "#38bdf8",
        },
    },
    "contrast": {
        "label": "Контрастная",
        "description": "Чистый чёрный фон и повышенная контрастность текста и рамок.",
        "colors": {
            "bg": "#000000", "bg_sidebar": "#000000", "bg_card": "#0d0d0d", "bg_card_alt": "#191919",
            "bg_input": "#060606", "border": "#505050", "border_soft": "#303030",
            "text": "#ffffff", "text_muted": "#cdcdcd", "text_dim": "#9a9a9a",
            "success": "#22c55e", "warning": "#f59e0b", "danger": "#ef4444", "info": "#38bdf8",
        },
    },
}
THEME_LABELS: dict[str, str] = {key: spec["label"] for key, spec in THEMES.items()}
THEME_DESCRIPTIONS: dict[str, str] = {key: spec["description"] for key, spec in THEMES.items()}

BASE_COLOR_KEYS: tuple[str, ...] = (
    "bg", "bg_sidebar", "bg_card", "bg_card_alt", "bg_input", "border", "border_soft",
    "text", "text_muted", "text_dim", "success", "warning", "danger", "info",
)


def theme_key(theme_name: str | None) -> str:
    """Return a valid theme id, falling back to the default theme."""
    return theme_name if isinstance(theme_name, str) and theme_name in THEMES else DEFAULT_THEME


def derive_palette(base: dict[str, str]) -> dict[str, str]:
    """Expand the base colours of a theme with surfaces, borders and interaction states."""
    c = dict(base)
    bg, card, alt = c["bg"], c["bg_card"], c["bg_card_alt"]
    border, soft = c["border"], c["border_soft"]
    text, muted, dim = c["text"], c["text_muted"], c["text_dim"]
    c["bg_dialog"] = _mix(bg, card, 0.5)
    c["bg_table"] = _mix(card, bg, 0.45)
    c["table_alt"] = _mix(c["bg_table"], alt, 0.5)
    c["table_head"] = _mix(alt, c["bg_table"], 0.35)
    c["raised"] = _mix(alt, border, 0.45)
    c["popup"] = _mix(card, alt, 0.5)
    c["chip"] = _mix(alt, border, 0.45)
    c["sidebar_border"] = _mix(c["bg_sidebar"], border, 0.55)
    c["nav_text"] = _mix(muted, text, 0.25)
    c["nav_hover"] = _mix(c["bg_sidebar"], alt, 0.7)
    c["border_strong"] = _mix(border, muted, 0.10)
    c["btn_bg"] = _mix(alt, border, 0.35)
    c["btn_hover"] = _mix(c["btn_bg"], text, 0.07)
    c["btn_pressed"] = _mix(c["btn_bg"], bg, 0.55)
    c["btn_disabled_bg"] = _mix(c["bg_input"], card, 0.35)
    c["ghost_text"] = _mix(muted, text, 0.45)
    c["indicator_border"] = _mix(border, dim, 0.45)
    c["scroll"] = _mix(alt, dim, 0.28)
    c["scroll_hover"] = _mix(c["scroll"], muted, 0.28)
    c["toast_border"] = _mix(border, text, 0.12)
    return c


def theme_colors(theme_name: str | None = None) -> dict[str, str]:
    """Full colour palette of the chosen dark theme (default: Графит)."""
    return derive_palette(THEMES[theme_key(theme_name)]["colors"])


COLORS = theme_colors(DEFAULT_THEME)


# Used when Qt cannot enumerate system fonts (e.g. the offscreen QPA plugin in headless tests).
_FALLBACK_FONT_FAMILIES: tuple[str, ...] = (
    "Segoe UI", "Arial", "Calibri", "Cambria", "Consolas", "Courier New", "Georgia", "Tahoma",
    "Times New Roman", "Trebuchet MS", "Verdana",
)
_FONT_FALLBACKS: tuple[str, ...] = (DEFAULT_FONT_FAMILY, "Segoe UI Emoji")


def font_families(family: str | None = None) -> list[str]:
    """Font family chain: chosen family first, then safe fallbacks (incl. emoji)."""
    primary = normalize_font_family(family)
    chain = [primary]
    if primary == DEFAULT_FONT_FAMILY:
        chain.append("Segoe UI Variable Text")
    for fallback in _FONT_FALLBACKS:
        if fallback not in chain:
            chain.append(fallback)
    return chain


def font_stack(family: str | None = None) -> str:
    """CSS/QSS ``font-family`` value for the chosen interface font."""
    quoted = ", ".join(f'"{name}"' for name in font_families(family))
    return f"{quoted}, sans-serif"


def available_fonts() -> list[str]:
    """Installed font families that support Cyrillic, sorted alphabetically.

    The offscreen Qt platform reports no fonts at all; in that case a short list of standard
    Windows families is returned so the settings page (and tests) remain usable.
    """
    names: list[str] = []
    try:
        names = list(QFontDatabase.families(QFontDatabase.WritingSystem.Cyrillic))
        if not names:
            names = list(QFontDatabase.families())
    except Exception:
        names = []
    families: set[str] = set()
    for raw in names:
        if not isinstance(raw, str):
            continue
        name = raw.strip()
        if not name or name.startswith(("@", ".")):
            continue
        cleaned = normalize_font_family(name)
        if cleaned == DEFAULT_FONT_FAMILY and name != DEFAULT_FONT_FAMILY:
            continue
        families.add(cleaned)
    if not families:
        families = set(_FALLBACK_FONT_FAMILIES)
    families.add(DEFAULT_FONT_FAMILY)
    return sorted(families, key=str.casefold)


def ensure_ui_assets() -> dict[str, str]:
    folder = paths.data_dir() / "ui_assets"
    folder.mkdir(parents=True, exist_ok=True)
    check = folder / "check.svg"
    check.write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16">'
        '<path d="M3.5 8.5l3 3 6-7" fill="none" stroke="#ffffff" stroke-width="2.2" '
        'stroke-linecap="round" stroke-linejoin="round"/></svg>',
        encoding="utf-8",
    )
    chevron = folder / "chevron-down.svg"
    chevron.write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16">'
        '<path d="M3.5 6l4.5 4.5L12.5 6" fill="none" stroke="#9aa3b8" stroke-width="1.8" '
        'stroke-linecap="round" stroke-linejoin="round"/></svg>',
        encoding="utf-8",
    )
    return {"check": check.as_posix(), "chevron": chevron.as_posix()}


def build_qss(accent_name: str = "violet", font_family: str | None = None,
              font_size: int | None = None, theme_name: str | None = None) -> str:
    accent = ACCENTS.get(accent_name, ACCENTS["violet"])
    accent_hover = _mix(accent, "#ffffff", 0.16)
    accent_pressed = _mix(accent, "#000000", 0.18)
    accent_soft = _rgba(accent, 18)
    accent_soft_hover = _rgba(accent, 28)
    assets = ensure_ui_assets()
    check_svg = assets["check"]
    chevron_svg = assets["chevron"]
    c = theme_colors(theme_name)
    family_css = font_stack(font_family)
    base_size = normalize_font_size(font_size)
    return f"""
* {{
    font-family: {family_css};
    font-size: {base_size}px;
    color: {c['text']};
    outline: 0;
}}
QMainWindow, QDialog, QWidget#root, QWidget#contentHost {{
    background-color: {c['bg']};
}}
QToolTip {{
    background-color: {c['raised']}; color: {c['text']}; border: 1px solid {c['border']};
    padding: 6px 8px; border-radius: 6px;
}}
QLabel {{ background: transparent; }}
QLabel#appLogo {{ font-size: 26px; font-weight: 800; color: #ffffff; }}
QLabel#appTagline {{ font-size: 11px; color: {c['text_dim']}; }}
QLabel#navSection {{ font-size: 10px; font-weight: 700; color: {c['text_dim']}; padding: 14px 12px 4px 12px; }}
QLabel#pageTitle {{ font-size: 24px; font-weight: 700; color: #ffffff; }}
QLabel#pageSubtitle {{ font-size: 13px; color: {c['text_muted']}; }}
QLabel#cardTitle {{ font-size: 14px; font-weight: 700; color: #ffffff; }}
QLabel#cardSubtitle {{ font-size: 12px; color: {c['text_muted']}; }}
QLabel#muted {{ color: {c['text_muted']}; }}
QLabel#dim {{ color: {c['text_dim']}; font-size: 12px; }}
QLabel#statValue {{ font-size: 22px; font-weight: 700; color: #ffffff; }}
QLabel#statLabel {{ font-size: 12px; font-weight: 600; color: {c['text_muted']}; }}
QLabel#statHint {{ font-size: 11px; color: {c['text_dim']}; }}
QLabel#bigValue {{ font-size: 17px; font-weight: 600; color: #ffffff; }}
QLabel#sectionTitle {{ font-size: 13px; font-weight: 700; color: {c['text']}; }}
QLabel#fontPreview {{
    background-color: {c['bg_input']}; border: 1px solid {c['border']}; border-radius: 10px;
    padding: 12px 14px; color: {c['text']};
}}
QLabel#warningBanner {{
    background-color: rgba(245, 158, 11, 14%); border: 1px solid rgba(245, 158, 11, 35%);
    color: #fbbf24; border-radius: 10px; padding: 10px 14px;
}}
QLabel#infoBanner {{
    background-color: {accent_soft}; border: 1px solid {_rgba(accent, 35)};
    color: {_mix(accent, '#ffffff', 0.72)}; border-radius: 10px; padding: 10px 14px;
}}
QLabel#pill {{
    border-radius: 10px; padding: 3px 10px; font-size: 11px; font-weight: 700;
    background-color: {c['chip']}; color: {c['text_muted']};
}}
QLabel#pill[tone="ok"] {{ background-color: rgba(34, 197, 94, 16%); color: #4ade80; }}
QLabel#pill[tone="warn"] {{ background-color: rgba(245, 158, 11, 16%); color: #fbbf24; }}
QLabel#pill[tone="bad"] {{ background-color: rgba(239, 68, 68, 16%); color: #f87171; }}
QLabel#pill[tone="info"] {{ background-color: rgba(56, 189, 248, 16%); color: #7dd3fc; }}
QLabel#pill[tone="accent"] {{ background-color: {accent_soft}; color: {_mix(accent, '#ffffff', 0.35)}; }}
QWidget#sidebar {{
    background-color: {c['bg_sidebar']};
    border-right: 1px solid {c['sidebar_border']};
}}
QPushButton#navButton {{
    text-align: left; padding: 9px 12px; border-radius: 9px; background: transparent;
    color: {c['nav_text']}; font-weight: 500; border: none; font-size: 13px;
}}
QPushButton#navButton:hover {{ background-color: {c['nav_hover']}; color: #ffffff; }}
QPushButton#navButton:checked {{ background-color: {accent_soft}; color: #ffffff; font-weight: 600; }}
QPushButton {{
    background-color: {c['btn_bg']}; color: {c['text']}; border: 1px solid {c['border_strong']};
    border-radius: 8px; padding: 7px 14px; font-weight: 600;
}}
QPushButton:hover {{ background-color: {c['btn_hover']}; border-color: {_mix(c['border_strong'], '#ffffff', 0.14)}; }}
QPushButton:pressed {{ background-color: {c['btn_pressed']}; }}
QPushButton:disabled {{ color: {c['text_dim']}; background-color: {c['btn_disabled_bg']}; border-color: {c['border_soft']}; }}
QPushButton[variant="primary"] {{ background-color: {accent}; border-color: {accent}; color: #ffffff; }}
QPushButton[variant="primary"]:hover {{ background-color: {accent_hover}; border-color: {accent_hover}; }}
QPushButton[variant="primary"]:pressed {{ background-color: {accent_pressed}; }}
QPushButton[variant="primary"]:disabled {{ background-color: {_mix(accent, c['bg'], 0.65)}; border-color: transparent; color: {_mix(accent, '#ffffff', 0.55)}; }}
QPushButton#elevateButton {{ font-size: 12px; padding: 6px 8px; }}
QPushButton#quickNavButton {{
    text-align: left; background-color: {c['bg_input']}; border: 1px solid {c['border']};
    border-radius: 9px; padding: 0px; font-weight: 500;
}}
QPushButton#quickNavButton:hover {{ background-color: {c['bg_card_alt']}; border-color: {accent}; }}
QPushButton#quickNavButton:pressed {{ background-color: {c['btn_pressed']}; }}
QLabel#quickNavButtonText {{ color: {c['nav_text']}; font-size: 12px; font-weight: 500; }}
QLabel#quickNavKeyHint {{
    color: {c['text_dim']}; font-size: 10px; font-weight: 700; background-color: {c['chip']};
    border-radius: 5px; padding: 2px 5px;
}}
QLineEdit#quickNavInput {{ padding: 9px 12px; font-size: 14px; }}
QListWidget#quickNavList {{
    background-color: {c['bg_input']}; border: 1px solid {c['border']}; border-radius: 10px;
    padding: 6px; outline: 0;
}}
QListWidget#quickNavList::item {{ border-radius: 8px; padding: 0px; }}
QListWidget#quickNavList::item:hover {{ background-color: {c['bg_card_alt']}; }}
QListWidget#quickNavList::item:selected {{ background-color: {accent_soft_hover}; color: #ffffff; }}
QWidget#quickNavRow {{ background: transparent; }}
QLabel#quickNavIcon {{ font-size: 15px; }}
QLabel#quickNavTitle {{ font-size: 13px; font-weight: 600; color: {c['text']}; }}
QLabel#quickNavSection {{ font-size: 11px; color: {c['text_dim']}; }}
QLabel#quickNavHint {{ font-size: 12px; color: {c['text_dim']}; }}
QPushButton[variant="danger"] {{ background-color: rgba(239, 68, 68, 14%); border-color: rgba(239, 68, 68, 40%); color: #f87171; }}
QPushButton[variant="danger"]:hover {{ background-color: rgba(239, 68, 68, 26%); border-color: rgba(239, 68, 68, 65%); }}
QPushButton[variant="success"] {{ background-color: rgba(34, 197, 94, 14%); border-color: rgba(34, 197, 94, 40%); color: #4ade80; }}
QPushButton[variant="success"]:hover {{ background-color: rgba(34, 197, 94, 26%); border-color: rgba(34, 197, 94, 65%); }}
QPushButton[variant="ghost"] {{ background-color: transparent; border-color: {c['border_strong']}; color: {c['ghost_text']}; }}
QPushButton[variant="ghost"]:hover {{ background-color: {c['bg_card_alt']}; color: #ffffff; }}
QPushButton[variant="link"] {{ background: transparent; border: none; color: {_mix(accent, '#ffffff', 0.25)}; padding: 4px 6px; }}
QPushButton[variant="link"]:hover {{ color: #ffffff; }}
QPushButton#dangerButton {{ background-color: #dc2626; border-color: #dc2626; color: #ffffff; }}
QPushButton#dangerButton:hover {{ background-color: #ef4444; border-color: #ef4444; }}
QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QComboBox {{
    background-color: {c['bg_input']}; border: 1px solid {c['border']}; border-radius: 8px;
    padding: 7px 10px; color: {c['text']}; selection-background-color: {accent}; selection-color: #ffffff;
}}
QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QSpinBox:focus, QComboBox:focus {{ border-color: {accent}; }}
QLineEdit:disabled, QComboBox:disabled {{ color: {c['text_dim']}; }}
QLineEdit#searchBox {{ padding-left: 12px; }}
QComboBox {{ padding-right: 28px; }}
QComboBox::drop-down {{ border: none; width: 26px; subcontrol-origin: padding; subcontrol-position: center right; }}
QComboBox::down-arrow {{ image: url({chevron_svg}); width: 12px; height: 12px; }}
QComboBox QAbstractItemView {{
    background-color: {c['popup']}; border: 1px solid {c['border_strong']}; border-radius: 8px; outline: 0;
    selection-background-color: {accent_soft_hover}; selection-color: #ffffff; padding: 4px;
}}
QCheckBox {{ spacing: 8px; color: {c['text']}; }}
QCheckBox::indicator {{ width: 17px; height: 17px; border-radius: 5px; border: 1px solid {c['indicator_border']}; background-color: {c['bg_input']}; }}
QCheckBox::indicator:hover {{ border-color: {accent}; }}
QCheckBox::indicator:checked {{ background-color: {accent}; border-color: {accent}; image: url({check_svg}); }}
QFrame#card {{
    background-color: {c['bg_card']}; border: 1px solid {c['border']}; border-radius: 14px;
}}
QFrame#statCard {{
    background-color: {c['bg_card']}; border: 1px solid {c['border']}; border-radius: 14px;
}}
QFrame#tableCard {{
    background-color: {c['bg_table']}; border: 1px solid {c['border']}; border-radius: 12px;
}}
QFrame#toolRow {{
    background-color: {c['bg_card_alt']}; border: 1px solid {c['border']}; border-radius: 10px;
}}
QFrame#hline {{ background-color: {c['border']}; border: none; }}
QWidget#secRow {{ background-color: {c['bg_card_alt']}; border-radius: 9px; }}
QProgressBar {{
    background-color: {c['btn_bg']}; border: none; border-radius: 5px; height: 8px; text-align: center;
    color: transparent; font-size: 1px;
}}
QProgressBar::chunk {{ border-radius: 5px; background-color: {accent}; }}
QProgressBar[tone="ok"]::chunk {{ background-color: {c['success']}; }}
QProgressBar[tone="warn"]::chunk {{ background-color: {c['warning']}; }}
QProgressBar[tone="bad"]::chunk {{ background-color: {c['danger']}; }}
QTableWidget {{
    background-color: transparent; alternate-background-color: {c['table_alt']}; border: none;
    selection-background-color: {accent_soft_hover}; selection-color: #ffffff;
    gridline-color: transparent; border-radius: 8px;
}}
QTableWidget::item {{ padding: 4px 8px; border-bottom: 1px solid {c['border_soft']}; }}
QTableWidget::item:selected {{ background-color: {accent_soft_hover}; color: #ffffff; }}
QTableWidget::indicator {{ width: 16px; height: 16px; border-radius: 4px; border: 1px solid {c['indicator_border']}; background-color: {c['bg_input']}; }}
QTableWidget::indicator:hover {{ border-color: {accent}; }}
QTableWidget::indicator:checked {{ background-color: {accent}; border-color: {accent}; image: url({check_svg}); }}
QHeaderView {{ background-color: transparent; }}
QHeaderView::section {{
    background-color: {c['table_head']}; color: {c['text_muted']}; border: none; border-bottom: 1px solid {c['border']};
    padding: 8px 8px; font-weight: 700; font-size: 11px;
}}
QTableCornerButton::section {{ background-color: {c['table_head']}; border: none; }}
QTabWidget::pane {{ border: none; background: transparent; top: 2px; }}
QTabBar {{ background: transparent; qproperty-drawBase: 0; }}
QTabBar::tab {{
    background: transparent; color: {c['text_muted']}; padding: 8px 16px; font-weight: 700;
    border: none; border-bottom: 2px solid transparent; margin-right: 4px;
}}
QTabBar::tab:hover {{ color: #ffffff; }}
QTabBar::tab:selected {{ color: #ffffff; border-bottom: 2px solid {accent}; }}
QTabBar#subTabs::tab {{
    background: transparent; color: {c['text_dim']}; padding: 5px 12px; font-weight: 600;
    border: none; border-bottom: 2px solid transparent; margin-right: 2px;
}}
QTabBar#subTabs::tab:hover {{ color: #ffffff; }}
QTabBar#subTabs::tab:selected {{ color: #ffffff; border-bottom: 2px solid {accent}; }}
QScrollArea {{ background: transparent; border: none; }}
QScrollArea > QWidget > QWidget {{ background: transparent; }}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: {c['scroll']}; border-radius: 4px; min-height: 30px; }}
QScrollBar::handle:vertical:hover {{ background: {c['scroll_hover']}; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; background: none; }}
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{ background: none; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: {c['scroll']}; border-radius: 4px; min-width: 30px; }}
QScrollBar::handle:horizontal:hover {{ background: {c['scroll_hover']}; }}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{ width: 0; background: none; }}
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{ background: none; }}
QMenu {{ background-color: {c['raised']}; border: 1px solid {c['border_strong']}; border-radius: 8px; padding: 5px; }}
QMenu::item {{ padding: 7px 18px; border-radius: 6px; color: {c['text']}; }}
QMenu::item:selected {{ background-color: {accent_soft_hover}; color: #ffffff; }}
QMenu::separator {{ height: 1px; background: {c['border']}; margin: 4px 8px; }}
QMessageBox {{ background-color: {c['bg_card']}; }}
QMessageBox QLabel {{ color: {c['text']}; }}
QDialog {{ background-color: {c['bg_dialog']}; }}
QSlider::groove:horizontal {{ height: 4px; background: {c['border']}; border-radius: 2px; }}
QSlider::handle:horizontal {{ background: {accent}; width: 14px; margin: -6px 0; border-radius: 7px; }}
QLabel#toast {{
    border-radius: 10px; padding: 10px 16px; font-weight: 600; color: #ffffff;
    background-color: {c['raised']}; border: 1px solid {c['toast_border']};
}}
QLabel#toast[tone="ok"] {{ background-color: #103322; border: 1px solid #1c5c3c; color: #86efac; }}
QLabel#toast[tone="bad"] {{ background-color: #3a1419; border: 1px solid #6b2029; color: #fca5a5; }}
QLabel#toast[tone="warn"] {{ background-color: #38280e; border: 1px solid #6b4a16; color: #fcd34d; }}
"""


def apply_theme(app: QApplication, accent_name: str = "violet", font_family: str | None = None,
                font_size: int | None = None, theme_name: str | None = None) -> None:
    app.setStyle("Fusion")
    family = normalize_font_family(font_family)
    size = normalize_font_size(font_size)
    theme = theme_key(theme_name)
    c = theme_colors(theme)
    base_font = QFont(family)
    base_font.setFamilies(font_families(family))
    base_font.setPixelSize(size)
    app.setFont(base_font)

    palette = QPalette()
    palette.setColor(QPalette.Window, QColor(c["bg"]))
    palette.setColor(QPalette.WindowText, QColor(c["text"]))
    palette.setColor(QPalette.Base, QColor(c["bg_input"]))
    palette.setColor(QPalette.AlternateBase, QColor(c["bg_card_alt"]))
    palette.setColor(QPalette.Text, QColor(c["text"]))
    palette.setColor(QPalette.Button, QColor(c["btn_bg"]))
    palette.setColor(QPalette.ButtonText, QColor(c["text"]))
    palette.setColor(QPalette.Highlight, QColor(ACCENTS.get(accent_name, ACCENTS["violet"])))
    palette.setColor(QPalette.HighlightedText, QColor("#ffffff"))
    palette.setColor(QPalette.ToolTipBase, QColor(c["raised"]))
    palette.setColor(QPalette.ToolTipText, QColor(c["text"]))
    palette.setColor(QPalette.PlaceholderText, QColor(c["text_dim"]))
    palette.setColor(QPalette.Disabled, QPalette.Text, QColor(c["text_dim"]))
    palette.setColor(QPalette.Disabled, QPalette.ButtonText, QColor(c["text_dim"]))
    app.setPalette(palette)
    app.setStyleSheet(build_qss(accent_name, family, size, theme))
