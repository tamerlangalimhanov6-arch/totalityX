"""Tests for built-in dark themes: config, palettes, QSS generation and the Settings page."""
from __future__ import annotations

import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtGui import QColor, QPalette  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from totalityx.core import config, paths  # noqa: E402
from totalityx.ui import theme  # noqa: E402
from totalityx.ui.pages.settings_page import SettingsPage  # noqa: E402

_APP = QApplication.instance() or QApplication([])

_HEX_RE = re.compile(r"^#[0-9a-f]{6}$")
_DERIVED_KEYS = (
    "bg_dialog", "bg_table", "table_alt", "table_head", "raised", "popup", "chip", "sidebar_border",
    "nav_text", "nav_hover", "border_strong", "btn_bg", "btn_hover", "btn_pressed", "btn_disabled_bg",
    "ghost_text", "indicator_border", "scroll", "scroll_hover", "toast_border",
)


def _luminance(hex_color: str) -> float:
    color = QColor(hex_color)

    def channel(value: int) -> float:
        c = value / 255.0
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    return (
        0.2126 * channel(color.red()) + 0.7152 * channel(color.green()) + 0.0722 * channel(color.blue())
    )


def _contrast(fg: str, bg: str) -> float:
    a, b = _luminance(fg), _luminance(bg)
    hi, lo = max(a, b), min(a, b)
    return (hi + 0.05) / (lo + 0.05)


class ThemeTestBase(unittest.TestCase):
    """Every test gets its own data directory so ui_assets/config.json never leak."""

    def setUp(self):
        self._old_env = os.environ.get("TOTALITYX_DATA_DIR")
        self.data_dir = tempfile.mkdtemp(prefix="totalityx_themes_")
        os.environ["TOTALITYX_DATA_DIR"] = self.data_dir
        self.addCleanup(self._restore_env)

    def _restore_env(self):
        if self._old_env is None:
            os.environ.pop("TOTALITYX_DATA_DIR", None)
        else:
            os.environ["TOTALITYX_DATA_DIR"] = self._old_env
        shutil.rmtree(self.data_dir, ignore_errors=True)


class FakeMain:
    """Minimal stand-in for MainWindow: config, live theme re-apply and toasts."""

    def __init__(self, cfg: dict):
        self.config = cfg
        self.applied: list[tuple] = []
        self.toasts: list[tuple[str, str]] = []

    def apply_config(self, restart_title: bool = False, initial: bool = False):
        cfg = self.config
        theme.apply_theme(
            QApplication.instance(), cfg.get("accent", "violet"),
            cfg.get("font_family"), cfg.get("font_size"), cfg.get("theme"),
        )
        self.applied.append((cfg.get("theme"), cfg.get("accent"), restart_title))

    def notify(self, text: str, tone: str = "ok"):
        self.toasts.append((text, tone))

    def relaunch_as_admin(self):
        pass


# ---------------------------------------------------------------------------
# config
# ---------------------------------------------------------------------------

class ThemeConfigTests(ThemeTestBase):
    def test_default_theme_is_graphite(self):
        self.assertEqual(config.DEFAULT_THEME, "graphite")
        self.assertEqual(config.DEFAULTS["theme"], "graphite")
        self.assertEqual(config.load_config()["theme"], "graphite")

    def test_every_builtin_theme_roundtrips(self):
        self.assertEqual(len(config.THEME_IDS), 7)
        for key in config.THEME_IDS:
            config.save_config(dict(config.DEFAULTS, theme=key))
            self.assertEqual(config.load_config()["theme"], key, key)

    def test_invalid_theme_falls_back_to_graphite(self):
        for bad in ("neon", "", "   ", "GRAPHITE", None, 42, ["midnight"], {"theme": "crimson"}):
            config.save_config(dict(config.DEFAULTS, theme=bad))
            self.assertEqual(config.load_config()["theme"], "graphite", repr(bad))

    def test_old_config_without_theme_gets_default_and_keeps_other_settings(self):
        paths.config_path().write_text(
            '{"accent": "cyan", "font_family": "Consolas", "font_size": 15}', encoding="utf-8"
        )
        loaded = config.load_config()
        self.assertEqual(loaded["theme"], "graphite")
        self.assertEqual(loaded["accent"], "cyan")
        self.assertEqual(loaded["font_family"], "Consolas")
        self.assertEqual(loaded["font_size"], 15)

    def test_red_accent_is_supported(self):
        self.assertEqual(config.ACCENTS["red"], "#ef4444")
        config.save_config(dict(config.DEFAULTS, accent="red", theme="crimson"))
        loaded = config.load_config()
        self.assertEqual(loaded["accent"], "red")
        self.assertEqual(loaded["theme"], "crimson")

    def test_invalid_accent_still_falls_back_to_violet(self):
        config.save_config(dict(config.DEFAULTS, accent="neon-pink", theme="midnight"))
        loaded = config.load_config()
        self.assertEqual(loaded["accent"], "violet")
        self.assertEqual(loaded["theme"], "midnight")


# ---------------------------------------------------------------------------
# palettes and generated stylesheet
# ---------------------------------------------------------------------------

class ThemePaletteTests(ThemeTestBase):
    def test_theme_table_matches_config_ids(self):
        self.assertEqual(tuple(theme.THEMES), config.THEME_IDS)
        labels = []
        for key, spec in theme.THEMES.items():
            self.assertTrue(spec["label"].strip(), key)
            self.assertTrue(spec["description"].strip(), key)
            labels.append(spec["label"])
            self.assertEqual(theme.THEME_LABELS[key], spec["label"])
            self.assertEqual(theme.THEME_DESCRIPTIONS[key], spec["description"])
        self.assertEqual(len(labels), len(set(labels)), "названия тем не должны повторяться")
        for expected in ("Графит", "Полночь", "Обсидиан", "Багровая", "Изумруд", "Аметист", "Контрастная"):
            self.assertIn(expected, labels)

    def test_every_theme_defines_all_base_colors(self):
        for key, spec in theme.THEMES.items():
            colors = spec["colors"]
            self.assertEqual(set(colors), set(theme.BASE_COLOR_KEYS), key)
            for name, value in colors.items():
                self.assertRegex(value, _HEX_RE, f"{key}.{name}={value!r}")
                self.assertTrue(QColor(value).isValid(), f"{key}.{name}={value!r}")

    def test_derived_palettes_are_complete(self):
        for key in config.THEME_IDS:
            palette = theme.theme_colors(key)
            for name in theme.BASE_COLOR_KEYS + _DERIVED_KEYS:
                self.assertIn(name, palette, f"{key}.{name}")
                self.assertRegex(palette[name], _HEX_RE, f"{key}.{name}={palette[name]!r}")

    def test_theme_key_and_colors_fall_back_to_default(self):
        self.assertEqual(theme.theme_key("crimson"), "crimson")
        for bad in (None, "", "nope", 123, ["midnight"]):
            self.assertEqual(theme.theme_key(bad), "graphite")
        self.assertEqual(theme.theme_colors(None), theme.theme_colors("graphite"))
        self.assertEqual(theme.theme_colors("graphite"), theme.COLORS)
        self.assertEqual(theme.COLORS["bg"], "#0d0f14")
        self.assertEqual(theme.COLORS["bg_card"], "#131720")
        self.assertEqual(theme.COLORS["border"], "#222838")

    def test_themes_are_distinct_dark_palettes(self):
        seen = set()
        for key in config.THEME_IDS:
            base = theme.THEMES[key]["colors"]
            signature = (base["bg"], base["bg_card"], base["bg_card_alt"], base["border"])
            self.assertNotIn(signature, seen, key)
            seen.add(signature)
            for surface in ("bg", "bg_sidebar", "bg_card", "bg_card_alt", "bg_input"):
                self.assertLess(_luminance(base[surface]), 0.05, f"{key}.{surface} должна быть тёмной")
        contrast = theme.THEMES["contrast"]["colors"]
        self.assertEqual(contrast["bg"], "#000000")
        self.assertEqual(contrast["text"], "#ffffff")

    def test_text_contrast_is_readable_in_every_theme(self):
        for key in config.THEME_IDS:
            c = theme.theme_colors(key)
            self.assertGreaterEqual(_contrast(c["text"], c["bg"]), 12.0, key)
            self.assertGreaterEqual(_contrast(c["text"], c["bg_card"]), 12.0, key)
            self.assertGreaterEqual(_contrast(c["text"], c["bg_card_alt"]), 12.0, key)
            self.assertGreaterEqual(_contrast(c["text"], c["bg_input"]), 12.0, key)
            self.assertGreaterEqual(_contrast(c["text"], c["btn_bg"]), 10.0, key)
            self.assertGreaterEqual(_contrast(c["text"], c["popup"]), 12.0, key)
            self.assertGreaterEqual(_contrast(c["text"], c["raised"]), 12.0, key)
            self.assertGreaterEqual(_contrast(c["text_muted"], c["bg_card"]), 5.0, key)
            self.assertGreaterEqual(_contrast(c["text_muted"], c["bg_table"]), 5.0, key)
            self.assertGreaterEqual(_contrast(c["text_muted"], c["table_head"]), 5.0, key)
            self.assertGreaterEqual(_contrast(c["text_dim"], c["bg_card"]), 3.0, key)
            self.assertGreaterEqual(_contrast(c["nav_text"], c["bg_sidebar"]), 7.0, key)
            self.assertGreaterEqual(_contrast(c["ghost_text"], c["bg_card"]), 7.0, key)

    def test_qss_is_generated_per_theme(self):
        styles = {key: theme.build_qss(theme_name=key) for key in config.THEME_IDS}
        self.assertEqual(len(set(styles.values())), len(config.THEME_IDS), "все темы должны давать разный QSS")
        self.assertEqual(styles["graphite"], theme.build_qss())
        self.assertEqual(styles["graphite"], theme.build_qss("violet", "Segoe UI", 13, "graphite"))
        for key, qss in styles.items():
            c = theme.theme_colors(key)
            self.assertEqual(qss.count("{"), qss.count("}"), key)
            self.assertNotIn("None", qss, key)
            self.assertIn(f"background-color: {c['bg']};", qss, key)
            self.assertIn(f"background-color: {c['bg_sidebar']};", qss, key)
            self.assertIn(f"background-color: {c['bg_card']};", qss, key)
            self.assertIn(f"background-color: {c['bg_card_alt']};", qss, key)
            self.assertIn(f"background-color: {c['bg_table']};", qss, key)
            self.assertIn(f"background-color: {c['bg_input']};", qss, key)
            self.assertIn(f"background-color: {c['popup']};", qss, key)
            self.assertIn(f"background-color: {c['raised']};", qss, key)
            self.assertIn(f"background-color: {c['btn_bg']};", qss, key)
            self.assertIn(f"alternate-background-color: {c['table_alt']};", qss, key)
            self.assertIn(f"color: {c['text']};", qss, key)
            self.assertIn(f"color: {c['text_muted']};", qss, key)
            self.assertIn(f"color: {c['text_dim']};", qss, key)
            self.assertIn(f"QFrame#hline {{ background-color: {c['border']};", qss, key)
            self.assertIn(f"QWidget#secRow {{ background-color: {c['bg_card_alt']};", qss, key)

    def test_unknown_theme_name_falls_back_to_graphite_qss(self):
        self.assertEqual(theme.build_qss(theme_name="does-not-exist"), theme.build_qss(theme_name="graphite"))

    def test_red_accent_in_theme_module(self):
        self.assertEqual(theme.ACCENTS["red"], "#ef4444")
        self.assertEqual(theme.ACCENT_LABELS["red"], "Красный")
        self.assertEqual(set(theme.ACCENTS), set(theme.ACCENT_LABELS))
        self.assertEqual(set(theme.ACCENTS), set(config.ACCENTS))
        self.assertIn("background-color: #ef4444;", theme.build_qss("red"))
        # Unknown accent still renders violet, not an empty value.
        self.assertIn("background-color: #7c5cff;", theme.build_qss("unknown-accent"))


class ThemeApplyTests(ThemeTestBase):
    def setUp(self):
        super().setUp()
        app = QApplication.instance()
        old_style = app.styleSheet()
        old_palette = QPalette(app.palette())
        self.addCleanup(lambda: app.setStyleSheet(old_style))
        self.addCleanup(lambda: app.setPalette(old_palette))

    def test_apply_theme_sets_palette_and_stylesheet_for_every_theme(self):
        app = QApplication.instance()
        for key in config.THEME_IDS:
            theme.apply_theme(app, "cyan", "Georgia", 15, key)
            c = theme.theme_colors(key)
            palette = app.palette()
            self.assertEqual(palette.color(QPalette.Window).name(), c["bg"], key)
            self.assertEqual(palette.color(QPalette.Base).name(), c["bg_input"], key)
            self.assertEqual(palette.color(QPalette.AlternateBase).name(), c["bg_card_alt"], key)
            self.assertEqual(palette.color(QPalette.Text).name(), c["text"], key)
            self.assertEqual(palette.color(QPalette.WindowText).name(), c["text"], key)
            self.assertEqual(palette.color(QPalette.Button).name(), c["btn_bg"], key)
            self.assertEqual(palette.color(QPalette.ToolTipBase).name(), c["raised"], key)
            self.assertEqual(palette.color(QPalette.Highlight).name(), "#06b6d4", key)
            qss = app.styleSheet()
            self.assertIn(f"background-color: {c['bg']};", qss, key)
            self.assertIn('font-family: "Georgia", "Segoe UI"', qss, key)
            self.assertIn("font-size: 15px;", qss, key)
            self.assertEqual(app.font().pixelSize(), 15, key)

    def test_invalid_theme_falls_back_to_graphite(self):
        app = QApplication.instance()
        theme.apply_theme(app, "violet", None, None, "no-such-theme")
        graphite = theme.theme_colors("graphite")
        self.assertEqual(app.palette().color(QPalette.Window).name(), graphite["bg"])
        self.assertIn(f"background-color: {graphite['bg']};", app.styleSheet())

    def test_switching_themes_back_and_forth(self):
        app = QApplication.instance()
        theme.apply_theme(app, "violet", None, None, "crimson")
        crimson_bg = theme.THEMES["crimson"]["colors"]["bg"]
        crimson_qss = app.styleSheet()
        self.assertEqual(app.palette().color(QPalette.Window).name(), crimson_bg)
        theme.apply_theme(app, "violet", None, None, "emerald")
        self.assertNotEqual(app.styleSheet(), crimson_qss)
        self.assertEqual(app.palette().color(QPalette.Window).name(), theme.THEMES["emerald"]["colors"]["bg"])
        theme.apply_theme(app, "violet", None, None, "crimson")
        self.assertEqual(app.styleSheet(), crimson_qss)
        self.assertEqual(app.palette().color(QPalette.Window).name(), crimson_bg)


# ---------------------------------------------------------------------------
# Settings page
# ---------------------------------------------------------------------------

class ThemeSettingsUiTests(ThemeTestBase):
    def _make_page(self, cfg: dict | None = None) -> tuple[FakeMain, SettingsPage]:
        app = QApplication.instance()
        old_style = app.styleSheet()
        old_palette = QPalette(app.palette())
        self.addCleanup(lambda: app.setStyleSheet(old_style))
        self.addCleanup(lambda: app.setPalette(old_palette))
        main = FakeMain(dict(config.DEFAULTS) if cfg is None else dict(cfg))
        return main, SettingsPage(main)

    def test_controls_show_current_theme(self):
        main, page = self._make_page()
        self.assertEqual(
            [page.theme_combo.itemData(i) for i in range(page.theme_combo.count())], list(config.THEME_IDS)
        )
        self.assertEqual(
            [page.theme_combo.itemText(i) for i in range(page.theme_combo.count())],
            [theme.THEME_LABELS[key] for key in config.THEME_IDS],
        )
        self.assertEqual(page.theme_combo.currentData(), "graphite")
        self.assertEqual(page.theme_combo.currentText(), "Графит")
        self.assertEqual(page.theme_hint.text(), theme.THEME_DESCRIPTIONS["graphite"])
        self.assertEqual(page.theme_hint.objectName(), "dim")
        self.assertIn("#7c5cff", page.logo_label.text())
        self.assertEqual(main.applied, [])

    def test_choosing_theme_applies_live_and_persists(self):
        main, page = self._make_page()
        midnight = theme.THEMES["midnight"]["colors"]
        page.theme_combo.setCurrentIndex(page.theme_combo.findData("midnight"))

        self.assertEqual(main.config["theme"], "midnight")
        self.assertEqual(main.applied, [("midnight", "violet", False)])
        self.assertEqual(main.toasts, [])
        self.assertEqual(config.load_config()["theme"], "midnight")
        self.assertTrue(paths.config_path().exists())
        app = QApplication.instance()
        self.assertIn(f"background-color: {midnight['bg']};", app.styleSheet())
        self.assertEqual(app.palette().color(QPalette.Window).name(), midnight["bg"])
        self.assertEqual(page.theme_hint.text(), theme.THEME_DESCRIPTIONS["midnight"])

    def test_each_theme_can_be_selected(self):
        main, page = self._make_page()
        for i, key in enumerate(config.THEME_IDS[1:], start=1):
            page.theme_combo.setCurrentIndex(page.theme_combo.findData(key))
            self.assertEqual(main.config["theme"], key)
            self.assertEqual(len(main.applied), i)
            self.assertEqual(main.applied[-1], (key, "violet", False))
            self.assertEqual(config.load_config()["theme"], key)
            self.assertEqual(page.theme_hint.text(), theme.THEME_DESCRIPTIONS[key])
            self.assertIn(f"background-color: {theme.theme_colors(key)['bg']};", QApplication.instance().styleSheet())
        # Back to the default theme.
        page.theme_combo.setCurrentIndex(page.theme_combo.findData("graphite"))
        self.assertEqual(main.config["theme"], "graphite")
        self.assertEqual(config.load_config()["theme"], "graphite")
        self.assertIn("background-color: #0d0f14;", QApplication.instance().styleSheet())

    def test_theme_change_keeps_font_and_accent(self):
        cfg = dict(config.DEFAULTS, accent="cyan", font_family="Consolas", font_size=15)
        main, page = self._make_page(cfg)
        page.theme_combo.setCurrentIndex(page.theme_combo.findData("emerald"))

        self.assertEqual(main.applied[-1], ("emerald", "cyan", False))
        self.assertEqual(main.config["font_family"], "Consolas")
        self.assertEqual(main.config["font_size"], 15)
        app = QApplication.instance()
        qss = app.styleSheet()
        self.assertIn("font-family: \"Consolas\", \"Segoe UI\", \"Segoe UI Emoji\", sans-serif;", qss)
        self.assertIn("font-size: 15px;", qss)
        self.assertIn(f"background-color: {theme.THEMES['emerald']['colors']['bg']};", qss)
        self.assertEqual(app.palette().color(QPalette.Highlight).name(), "#06b6d4")
        self.assertEqual(app.font().pixelSize(), 15)

    def test_same_theme_does_not_trigger_redundant_saves(self):
        main, page = self._make_page()
        page.theme_combo.setCurrentIndex(page.theme_combo.findData("graphite"))
        page._on_theme_changed(page.theme_combo.currentIndex())
        self.assertEqual(main.applied, [])

        page.theme_combo.setCurrentIndex(page.theme_combo.findData("amethyst"))
        self.assertEqual(len(main.applied), 1)
        page._on_theme_changed(page.theme_combo.currentIndex())
        self.assertEqual(len(main.applied), 1)

    def test_sync_reflects_external_theme_change(self):
        main, page = self._make_page()
        main.config["theme"] = "obsidian"
        page.on_show()
        self.assertEqual(page.theme_combo.currentData(), "obsidian")
        self.assertEqual(page.theme_combo.currentText(), "Обсидиан")
        self.assertEqual(page.theme_hint.text(), theme.THEME_DESCRIPTIONS["obsidian"])
        self.assertEqual(main.applied, [], "синхронизация контролов не должна повторно применять тему")

    def test_unknown_saved_theme_does_not_break_settings(self):
        cfg = dict(config.DEFAULTS, theme="bogus-theme")
        main, page = self._make_page(cfg)
        self.assertEqual(page.theme_combo.currentData(), "graphite")
        self.assertEqual(page.theme_hint.text(), theme.THEME_DESCRIPTIONS["graphite"])
        self.assertEqual(main.applied, [])
        # The user can still pick a real theme afterwards.
        page.theme_combo.setCurrentIndex(page.theme_combo.findData("crimson"))
        self.assertEqual(main.config["theme"], "crimson")
        self.assertEqual(config.load_config()["theme"], "crimson")

    def test_accent_change_updates_logo_color(self):
        main, page = self._make_page()
        page.accent_combo.setCurrentIndex(page.accent_combo.findData("red"))
        self.assertIn("color:#ef4444", page.logo_label.text())
        page.accent_combo.setCurrentIndex(page.accent_combo.findData("cyan"))
        self.assertIn("color:#06b6d4", page.logo_label.text())

    def test_reset_restores_theme_accent_and_font(self):
        cfg = dict(config.DEFAULTS, theme="crimson", accent="red", font_family="Georgia", font_size=17)
        main, page = self._make_page(cfg)
        self.assertIn("color:#ef4444", page.logo_label.text())
        with mock.patch("totalityx.ui.pages.settings_page.confirm", return_value=True):
            page._reset()

        self.assertEqual(main.config["theme"], "graphite")
        self.assertEqual(main.config["accent"], "violet")
        self.assertEqual(main.config["font_family"], "Segoe UI")
        self.assertEqual(main.config["font_size"], 13)
        self.assertEqual(page.theme_combo.currentData(), "graphite")
        self.assertEqual(page.accent_combo.currentData(), "violet")
        self.assertEqual(page.font_combo.currentText(), "Segoe UI")
        self.assertEqual(page.size_combo.currentData(), 13)
        self.assertEqual(page.theme_hint.text(), theme.THEME_DESCRIPTIONS["graphite"])
        self.assertIn("color:#7c5cff", page.logo_label.text())
        self.assertEqual(main.applied[-1], ("graphite", "violet", True))
        self.assertEqual(main.toasts[-1], ("Настройки сброшены", "ok"))
        saved = config.load_config()
        self.assertEqual((saved["theme"], saved["accent"], saved["font_family"], saved["font_size"]),
                         ("graphite", "violet", "Segoe UI", 13))
        app = QApplication.instance()
        self.assertIn("background-color: #0d0f14;", app.styleSheet())
        self.assertEqual(app.palette().color(QPalette.Window).name(), "#0d0f14")


if __name__ == "__main__":
    unittest.main()
