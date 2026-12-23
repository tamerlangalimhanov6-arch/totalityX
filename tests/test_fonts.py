"""Tests for interface font settings: sanitizing, QSS theming and the Settings page.

Run:
    .venv\\Scripts\\python.exe -m unittest discover -s tests -p "test_*.py" -v
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication  # noqa: E402

from totalityx.core import config, paths  # noqa: E402
from totalityx.ui import theme  # noqa: E402
from totalityx.ui.pages.settings_page import SettingsPage  # noqa: E402

_APP = QApplication.instance() or QApplication([])


class FontTestBase(unittest.TestCase):
    """Every test gets its own data directory so ui_assets/config.json never leak."""

    def setUp(self):
        self._old_env = os.environ.get("TOTALITYX_DATA_DIR")
        self.data_dir = tempfile.mkdtemp(prefix="totalityx_fonts_")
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
        self.applied.append((
            cfg.get("accent"), cfg.get("font_family"), cfg.get("font_size"), cfg.get("theme"), restart_title,
        ))

    def notify(self, text: str, tone: str = "ok"):
        self.toasts.append((text, tone))

    def relaunch_as_admin(self):
        pass


class FontThemeTests(FontTestBase):
    def setUp(self):
        super().setUp()
        app = QApplication.instance()
        old_style = app.styleSheet()
        self.addCleanup(lambda: app.setStyleSheet(old_style))

    def test_font_families_chain(self):
        self.assertEqual(theme.font_families("Consolas"), ["Consolas", "Segoe UI", "Segoe UI Emoji"])
        self.assertEqual(
            theme.font_families("Segoe UI"), ["Segoe UI", "Segoe UI Variable Text", "Segoe UI Emoji"]
        )
        self.assertEqual(theme.font_families("Segoe UI Emoji"), ["Segoe UI Emoji", "Segoe UI"])
        self.assertEqual(theme.font_families(None), theme.font_families("Segoe UI"))
        self.assertEqual(theme.font_stack("Consolas"), '"Consolas", "Segoe UI", "Segoe UI Emoji", sans-serif')

    def test_default_qss_uses_segoe_ui_and_13px(self):
        qss = theme.build_qss()
        self.assertIn('font-family: "Segoe UI", "Segoe UI Variable Text", "Segoe UI Emoji", sans-serif;', qss)
        self.assertIn("font-size: 13px;", qss)

    def test_custom_font_and_size_in_qss(self):
        qss = theme.build_qss("cyan", "Consolas", 16)
        self.assertIn('font-family: "Consolas", "Segoe UI", "Segoe UI Emoji", sans-serif;', qss)
        self.assertIn("font-size: 16px;", qss)
        self.assertIn("QLabel#fontPreview", qss)
        self.assertIn("#06b6d4", qss)

    def test_invalid_font_and_size_fall_back_in_qss(self):
        for bad_family in (None, "", "   ", 123, '"""'):
            qss = theme.build_qss("violet", bad_family, 15)
            self.assertIn('font-family: "Segoe UI", "Segoe UI Variable Text", "Segoe UI Emoji", sans-serif;', qss)
        for bad_size in (None, 0, 10, 19, 99, "15", 13.5, True):
            qss = theme.build_qss("violet", "Arial", bad_size)
            self.assertIn('font-family: "Arial", "Segoe UI", "Segoe UI Emoji", sans-serif;', qss)
            self.assertIn("font-size: 13px;", qss)

    def test_font_family_cannot_break_out_of_qss_string(self):
        bad = 'Arial"; }\nQWidget { color: red; } /*'
        self.assertEqual(theme.normalize_font_family(bad), "Arial QWidget color red")
        qss = theme.build_qss("violet", bad)
        self.assertEqual(qss.count("color: red"), 0)
        self.assertEqual(qss.count("/*"), 0)
        self.assertIn('font-family: "Arial QWidget color red", "Segoe UI", "Segoe UI Emoji", sans-serif;', qss)
        # Only comments-free, balanced rules: the injected fragment stayed inside the quoted family name.
        self.assertEqual(qss.count("{"), qss.count("}"))

    def test_available_fonts_list_is_clean_and_sorted(self):
        fonts = theme.available_fonts()
        self.assertTrue(fonts)
        self.assertIn("Segoe UI", fonts)
        self.assertEqual(len(fonts), len(set(fonts)))
        self.assertEqual(fonts, sorted(fonts, key=str.casefold))
        for name in fonts:
            self.assertTrue(name)
            self.assertEqual(name, name.strip())
            self.assertFalse(name.startswith(("@", ".")), name)

    def test_apply_theme_sets_application_font_stylesheet_and_palette(self):
        app = QApplication.instance()
        theme.apply_theme(app, "green", "Georgia", 17)
        self.assertIn('font-family: "Georgia", "Segoe UI", "Segoe UI Emoji", sans-serif;', app.styleSheet())
        self.assertIn("font-size: 17px;", app.styleSheet())
        self.assertEqual(app.font().pixelSize(), 17)
        self.assertEqual(app.font().family(), "Georgia")
        self.assertEqual(app.font().families()[0], "Georgia")

        # Invalid values in config must never break the theme.
        theme.apply_theme(app, "green", 'Georgia"; } QWidget { color: red', 99)
        self.assertNotIn("QWidget { color: red", app.styleSheet())
        self.assertIn("font-size: 13px;", app.styleSheet())
        self.assertEqual(app.font().pixelSize(), 13)


class FontSettingsUiTests(FontTestBase):
    def _make_page(self, cfg: dict | None = None) -> tuple[FakeMain, SettingsPage]:
        app = QApplication.instance()
        old_style = app.styleSheet()
        self.addCleanup(lambda: app.setStyleSheet(old_style))
        main = FakeMain(dict(config.DEFAULTS) if cfg is None else dict(cfg))
        return main, SettingsPage(main)

    def test_controls_show_current_font_settings(self):
        main, page = self._make_page()
        families = theme.available_fonts()
        self.assertEqual([page.font_combo.itemText(i) for i in range(page.font_combo.count())], families)
        self.assertEqual(page.font_combo.currentText(), "Segoe UI")
        self.assertEqual(
            [page.size_combo.itemData(i) for i in range(page.size_combo.count())], list(config.FONT_SIZES)
        )
        self.assertEqual(page.size_combo.currentData(), 13)
        self.assertIn("Segoe UI:", page.font_preview.text())
        self.assertIn("Быстрая проверка", page.font_preview.text())
        self.assertIn("font-size: 13px;", page.font_preview.styleSheet())
        self.assertEqual(main.applied, [])

    def test_choosing_font_applies_live_and_persists(self):
        main, page = self._make_page()
        idx = page.font_combo.findText("Consolas")
        self.assertGreaterEqual(idx, 0)
        page.font_combo.setCurrentIndex(idx)

        self.assertEqual(main.config["font_family"], "Consolas")
        self.assertEqual(main.applied[-1][:3], ("violet", "Consolas", 13))
        self.assertEqual(config.load_config()["font_family"], "Consolas")
        self.assertIn('"Consolas", "Segoe UI"', QApplication.instance().styleSheet())
        self.assertIn("Consolas:", page.font_preview.text())
        self.assertEqual(main.toasts, [])
        self.assertEqual(paths.config_path().exists(), True)

    def test_choosing_size_applies_live_and_persists(self):
        main, page = self._make_page()
        idx = page.size_combo.findData(16)
        self.assertGreaterEqual(idx, 0)
        page.size_combo.setCurrentIndex(idx)

        self.assertEqual(main.config["font_size"], 16)
        self.assertEqual(main.applied[-1][:3], ("violet", "Segoe UI", 16))
        self.assertEqual(config.load_config()["font_size"], 16)
        self.assertIn("font-size: 16px;", QApplication.instance().styleSheet())
        self.assertIn("font-size: 16px;", page.font_preview.styleSheet())
        self.assertEqual(QApplication.instance().font().pixelSize(), 16)

    def test_font_and_size_changes_do_not_trigger_redundant_saves(self):
        main, page = self._make_page()
        page.font_combo.setCurrentIndex(page.font_combo.findText("Segoe UI"))
        page.size_combo.setCurrentIndex(page.size_combo.findData(13))
        self.assertEqual(main.applied, [])

        page.font_combo.setCurrentIndex(page.font_combo.findText("Georgia"))
        self.assertEqual(len(main.applied), 1)
        page.size_combo.setCurrentIndex(page.size_combo.findData(15))
        self.assertEqual(len(main.applied), 2)
        self.assertEqual(main.config["font_family"], "Georgia")
        self.assertEqual(main.config["font_size"], 15)

    def test_sync_reflects_external_config_changes(self):
        main, page = self._make_page()
        main.config["font_family"] = "Georgia"
        main.config["font_size"] = 15
        page.on_show()
        self.assertEqual(page.font_combo.currentText(), "Georgia")
        self.assertEqual(page.size_combo.currentData(), 15)
        self.assertIn("font-size: 15px;", page.font_preview.styleSheet())
        self.assertEqual(main.applied, [], "syncing controls must not re-apply the theme")

    def test_missing_saved_font_is_shown_and_kept(self):
        cfg = dict(config.DEFAULTS, font_family="totalityX Missing Font", font_size=14)
        main, page = self._make_page(cfg)
        self.assertEqual(page.font_combo.currentText(), "totalityX Missing Font")
        self.assertEqual(page.size_combo.currentData(), 14)
        self.assertEqual(page.font_combo.findText("totalityX Missing Font") >= 0, True)
        self.assertEqual(main.applied, [])
        self.assertFalse(paths.config_path().exists(), "creating the page must not save config")
        # Switching to an installed font replaces the missing one normally.
        page.font_combo.setCurrentIndex(page.font_combo.findText("Arial"))
        self.assertEqual(main.config["font_family"], "Arial")
        self.assertEqual(config.load_config()["font_family"], "Arial")


if __name__ == "__main__":
    unittest.main()
