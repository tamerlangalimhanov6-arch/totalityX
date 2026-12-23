"""User settings stored as JSON in %LOCALAPPDATA%\\totalityX\\config.json."""
from __future__ import annotations

import json

from . import paths, virustotal
from .logger import get_logger

log = get_logger("config")

DEFAULT_FONT_FAMILY = "Segoe UI"
DEFAULT_FONT_SIZE = 13
FONT_SIZES: tuple[int, ...] = (11, 12, 13, 14, 15, 16, 17, 18)
DEFAULT_THEME = "graphite"
THEME_IDS: tuple[str, ...] = ("graphite", "midnight", "obsidian", "crimson", "emerald", "amethyst", "contrast")
DEFAULT_WINDOW_MODE = "normal"
WINDOW_MODE_IDS: tuple[str, ...] = (
    "normal", "compact", "maximized", "fullscreen",
    "left", "right", "top", "bottom",
    "top_left", "top_right", "bottom_left", "bottom_right",
)

DEFAULTS: dict = {
    "random_title": False,
    "always_on_top": False,
    "window_mode": DEFAULT_WINDOW_MODE,
    "auto_update": False,
    "confirm_actions": True,
    "backup_before_fix": True,
    "theme": DEFAULT_THEME,
    "accent": "violet",
    "font_family": DEFAULT_FONT_FAMILY,
    "font_size": DEFAULT_FONT_SIZE,
    "scan_zip": True,
    "virustotal_api_key": "",
    "update_url": "",
}

ACCENTS = {
    "violet": "#7c5cff",
    "cyan": "#06b6d4",
    "green": "#10b981",
    "orange": "#f97316",
    "red": "#ef4444",
}

# Characters that must never reach the stylesheet (quotes, braces, semicolons, angle brackets, colon, comments).
_FONT_STRIP_TABLE = str.maketrans("", "", "\"'\\{};<>:/*")
_MAX_FONT_FAMILY_LEN = 64


def normalize_font_family(value) -> str:
    """Sanitize a font family name; fall back to Segoe UI for anything unusable."""
    if not isinstance(value, str):
        return DEFAULT_FONT_FAMILY
    cleaned = " ".join(value.translate(_FONT_STRIP_TABLE).split())
    if not cleaned or len(cleaned) > _MAX_FONT_FAMILY_LEN:
        return DEFAULT_FONT_FAMILY
    return cleaned


def normalize_font_size(value) -> int:
    """Return a supported base font size in px or the default (13)."""
    if isinstance(value, int) and not isinstance(value, bool) and value in FONT_SIZES:
        return value
    return DEFAULT_FONT_SIZE


def normalize_window_mode(value) -> str:
    """Return a supported window mode id or the default ('normal')."""
    if isinstance(value, str) and value in WINDOW_MODE_IDS:
        return value
    return DEFAULT_WINDOW_MODE


def load_config() -> dict:
    cfg = dict(DEFAULTS)
    try:
        path = paths.config_path()
        if path.exists():
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for key in DEFAULTS:
                    if key in raw:
                        cfg[key] = raw[key]
    except Exception:
        log.exception("Failed to load config, using defaults")
    if cfg.get("accent") not in ACCENTS:
        cfg["accent"] = "violet"
    if cfg.get("theme") not in THEME_IDS:
        cfg["theme"] = DEFAULT_THEME
    cfg["font_family"] = normalize_font_family(cfg.get("font_family"))
    cfg["font_size"] = normalize_font_size(cfg.get("font_size"))
    cfg["window_mode"] = normalize_window_mode(cfg.get("window_mode"))
    if not isinstance(cfg.get("scan_zip"), bool):
        cfg["scan_zip"] = True
    cfg["virustotal_api_key"] = virustotal.normalize_api_key(cfg.get("virustotal_api_key"))
    return cfg


def save_config(cfg: dict) -> None:
    try:
        paths.config_path().write_text(
            json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    except Exception:
        log.exception("Failed to save config")
