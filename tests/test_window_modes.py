"""Tests for window size/position presets: config, geometry, Settings UI and MainWindow."""
from __future__ import annotations

import os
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
_SESSION_DATA = tempfile.mkdtemp(prefix="totalityx_window_tests_")
os.environ["TOTALITYX_DATA_DIR"] = _SESSION_DATA

from PySide6.QtCore import QRect, QSize, Qt  # noqa: E402
from PySide6.QtGui import QPalette  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from totalityx.core import config, paths  # noqa: E402
from totalityx.ui import window_modes  # noqa: E402
from totalityx.ui.main_window import MainWindow  # noqa: E402
from totalityx.ui.pages import settings_page as settings_page_module  # noqa: E402
from totalityx.ui.pages.settings_page import SettingsPage  # noqa: E402

_APP = QApplication.instance() or QApplication([])


def tearDownModule():
    import logging

    root = logging.getLogger("totalityx")
    for handler in list(root.handlers):
        handler.close()
        root.removeHandler(handler)
    shutil.rmtree(_SESSION_DATA, ignore_errors=True)


class WindowModeTestBase(unittest.TestCase):
    def setUp(self):
        self._old_env = os.environ.get("TOTALITYX_DATA_DIR")
        self.data_dir = tempfile.mkdtemp(prefix="totalityx_window_")
        os.environ["TOTALITYX_DATA_DIR"] = self.data_dir
        self.addCleanup(self._restore_env)
        app = QApplication.instance()
        old_style = app.styleSheet()
        old_palette = QPalette(app.palette())
        self.addCleanup(lambda: app.setStyleSheet(old_style))
        self.addCleanup(lambda: app.setPalette(old_palette))

    def _restore_env(self):
        if self._old_env is None:
            os.environ.pop("TOTALITYX_DATA_DIR", None)
        else:
            os.environ["TOTALITYX_DATA_DIR"] = self._old_env
        shutil.rmtree(self.data_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# config
# ---------------------------------------------------------------------------

class WindowModeConfigTests(WindowModeTestBase):
    def test_default_is_normal(self):
        self.assertEqual(config.DEFAULT_WINDOW_MODE, "normal")
        self.assertEqual(config.DEFAULTS["window_mode"], "normal")
        self.assertEqual(config.load_config()["window_mode"], "normal")

    def test_every_mode_roundtrips(self):
        self.assertEqual(len(config.WINDOW_MODE_IDS), 12)
        self.assertEqual(len(set(config.WINDOW_MODE_IDS)), len(config.WINDOW_MODE_IDS))
        for mode in config.WINDOW_MODE_IDS:
            config.save_config(dict(config.DEFAULTS, window_mode=mode))
            self.assertEqual(config.load_config()["window_mode"], mode, mode)

    def test_invalid_mode_falls_back_to_normal(self):
        for bad in ("center", "", "   ", "LEFT", "top-left", None, 42, True, ["left"], {"window_mode": "left"}):
            config.save_config(dict(config.DEFAULTS, window_mode=bad, accent="cyan"))
            loaded = config.load_config()
            self.assertEqual(loaded["window_mode"], "normal", repr(bad))
            self.assertEqual(loaded["accent"], "cyan")

    def test_old_config_without_window_mode_gets_default(self):
        paths.config_path().write_text('{"accent": "cyan", "window_mode_old": "left"}', encoding="utf-8")
        loaded = config.load_config()
        self.assertEqual(loaded["window_mode"], "normal")
        self.assertEqual(loaded["accent"], "cyan")

    def test_normalize_window_mode(self):
        self.assertEqual(config.normalize_window_mode("top_left"), "top_left")
        self.assertEqual(config.normalize_window_mode("fullscreen"), "fullscreen")
        for bad in (None, "bogus", 1, True, []):
            self.assertEqual(config.normalize_window_mode(bad), "normal")


# ---------------------------------------------------------------------------
# geometry helpers
# ---------------------------------------------------------------------------

class _FakeScreen:
    def __init__(self, rect: QRect):
        self._rect = rect

    def availableGeometry(self) -> QRect:
        return self._rect


class _FakeApp:
    def __init__(self, screen):
        self._screen = screen

    def primaryScreen(self):
        return self._screen


class _FakeQApplication:
    app = None

    @classmethod
    def instance(cls):
        return cls.app


class WindowModeGeometryTests(unittest.TestCase):
    def test_labels_and_hints_cover_all_config_modes(self):
        self.assertEqual(tuple(window_modes.WINDOW_MODE_LABELS), config.WINDOW_MODE_IDS)
        self.assertEqual(tuple(window_modes.WINDOW_MODE_HINTS), config.WINDOW_MODE_IDS)
        self.assertEqual(len(set(window_modes.WINDOW_MODE_LABELS.values())), len(config.WINDOW_MODE_IDS))
        for key in config.WINDOW_MODE_IDS:
            self.assertTrue(window_modes.WINDOW_MODE_LABELS[key].strip(), key)
            self.assertTrue(window_modes.WINDOW_MODE_HINTS[key].strip(), key)

    def test_snap_modes_match_config_ids(self):
        for key in window_modes.SNAP_MODES:
            self.assertIn(key, config.WINDOW_MODE_IDS)
        self.assertNotIn("normal", window_modes.SNAP_MODES)
        self.assertNotIn("compact", window_modes.SNAP_MODES)
        self.assertNotIn("maximized", window_modes.SNAP_MODES)
        self.assertNotIn("fullscreen", window_modes.SNAP_MODES)

    def test_invalid_snap_mode_raises(self):
        for bad in ("normal", "compact", "maximized", "fullscreen", "center", "", None):
            with self.assertRaises(ValueError):
                window_modes.snap_rect(bad, QRect(0, 0, 1920, 1040))

    def test_normal_rect_centers_and_fits(self):
        self.assertEqual(window_modes.normal_rect(QRect(0, 0, 1920, 1040)), QRect(270, 75, 1380, 890))
        self.assertEqual(window_modes.normal_rect(QRect(100, 50, 1920, 1040)), QRect(370, 125, 1380, 890))
        self.assertEqual(window_modes.normal_rect(QRect(0, 0, 1024, 728)), QRect(0, 0, 1024, 728))
        self.assertEqual(window_modes.normal_rect(QRect(0, 0, 1600, 800)), QRect(110, 0, 1380, 800))

    def test_compact_rect_centers_and_fits(self):
        avail = QRect(0, 0, 1920, 1040)
        self.assertEqual(window_modes.compact_rect(avail), QRect(385, 150, 1150, 740))
        self.assertEqual(window_modes.compact_rect(QRect(100, 50, 1920, 1040)), QRect(485, 200, 1150, 740))
        self.assertEqual(window_modes.compact_rect(QRect(0, 0, 1024, 728)), QRect(0, 0, 1024, 728))
        self.assertEqual(window_modes.compact_rect(QRect(0, 0, 1600, 800)), QRect(225, 30, 1150, 740))
        self.assertLess(window_modes.COMPACT_WIDTH, window_modes.NORMAL_WIDTH)
        self.assertLess(window_modes.COMPACT_HEIGHT, window_modes.NORMAL_HEIGHT)
        self.assertGreaterEqual(window_modes.COMPACT_WIDTH, window_modes.NORMAL_MIN_WIDTH)
        self.assertGreaterEqual(window_modes.COMPACT_HEIGHT, window_modes.NORMAL_MIN_HEIGHT)
        self.assertEqual(window_modes.windowed_rect("normal", avail), window_modes.normal_rect(avail))
        self.assertEqual(window_modes.windowed_rect("compact", avail), window_modes.compact_rect(avail))
        self.assertEqual(window_modes.windowed_rect("bogus", avail), window_modes.normal_rect(avail))

    def test_halves_cover_available_area(self):
        avail = QRect(0, 0, 1920, 1040)
        self.assertEqual(window_modes.snap_rect("left", avail), QRect(0, 0, 960, 1040))
        self.assertEqual(window_modes.snap_rect("right", avail), QRect(960, 0, 960, 1040))
        self.assertEqual(window_modes.snap_rect("top", avail), QRect(0, 0, 1920, 520))
        self.assertEqual(window_modes.snap_rect("bottom", avail), QRect(0, 520, 1920, 520))

        odd = QRect(10, 20, 1919, 1031)
        left = window_modes.snap_rect("left", odd)
        right = window_modes.snap_rect("right", odd)
        top = window_modes.snap_rect("top", odd)
        bottom = window_modes.snap_rect("bottom", odd)
        self.assertEqual(left.topLeft(), odd.topLeft())
        self.assertEqual(left.x() + left.width(), right.x())
        self.assertEqual(right.x() + right.width(), odd.x() + odd.width())
        self.assertEqual((left.width(), right.width()), (959, 960))
        self.assertEqual(top.topLeft(), odd.topLeft())
        self.assertEqual(top.y() + top.height(), bottom.y())
        self.assertEqual(bottom.y() + bottom.height(), odd.y() + odd.height())
        self.assertEqual((top.height(), bottom.height()), (515, 516))

    def test_quarters_cover_available_area(self):
        avail = QRect(0, 0, 1920, 1040)
        self.assertEqual(window_modes.snap_rect("top_left", avail), QRect(0, 0, 960, 520))
        self.assertEqual(window_modes.snap_rect("top_right", avail), QRect(960, 0, 960, 520))
        self.assertEqual(window_modes.snap_rect("bottom_left", avail), QRect(0, 520, 960, 520))
        self.assertEqual(window_modes.snap_rect("bottom_right", avail), QRect(960, 520, 960, 520))

        odd = QRect(7, 11, 1919, 1031)
        quads = {m: window_modes.snap_rect(m, odd) for m in
                 ("top_left", "top_right", "bottom_left", "bottom_right")}
        tl, tr, bl, br = (quads[m] for m in ("top_left", "top_right", "bottom_left", "bottom_right"))
        self.assertEqual(tl.topLeft(), odd.topLeft())
        self.assertEqual(tl.x() + tl.width(), tr.x())
        self.assertEqual(bl.x() + bl.width(), br.x())
        self.assertEqual(tr.x() + tr.width(), odd.x() + odd.width())
        self.assertEqual(br.x() + br.width(), odd.x() + odd.width())
        self.assertEqual(tl.y() + tl.height(), bl.y())
        self.assertEqual(tr.y() + tr.height(), br.y())
        self.assertEqual(bl.y() + bl.height(), odd.y() + odd.height())
        self.assertEqual(br.y() + br.height(), odd.y() + odd.height())
        self.assertEqual(tl.width() * tl.height() + tr.width() * tr.height()
                         + bl.width() * bl.height() + br.width() * br.height(),
                         odd.width() * odd.height())

    def test_primary_available_geometry_uses_primary_screen(self):
        _FakeQApplication.app = _FakeApp(_FakeScreen(QRect(0, 0, 1600, 860)))
        with mock.patch.object(window_modes, "QApplication", _FakeQApplication):
            self.assertEqual(window_modes.primary_available_geometry(), QRect(0, 0, 1600, 860))

    def test_primary_available_geometry_fallback(self):
        class _NoScreenApp:
            def primaryScreen(self):
                return None

        _FakeQApplication.app = _NoScreenApp()
        with mock.patch.object(window_modes, "QApplication", _FakeQApplication):
            self.assertEqual(window_modes.primary_available_geometry(), QRect(0, 0, 1920, 1040))
        _FakeQApplication.app = _FakeApp(_FakeScreen(QRect()))
        with mock.patch.object(window_modes, "QApplication", _FakeQApplication):
            self.assertEqual(window_modes.primary_available_geometry(), QRect(0, 0, 1920, 1040))

    def test_constants_match_layout_expectations(self):
        self.assertEqual((window_modes.NORMAL_WIDTH, window_modes.NORMAL_HEIGHT), (1380, 890))
        self.assertEqual((window_modes.COMPACT_WIDTH, window_modes.COMPACT_HEIGHT), (1150, 740))
        self.assertEqual((window_modes.NORMAL_MIN_WIDTH, window_modes.NORMAL_MIN_HEIGHT), (1120, 720))
        self.assertEqual(window_modes.WINDOW_MODE_LABELS["compact"], "Компактное окно")
        self.assertIn("1150×740", window_modes.WINDOW_MODE_HINTS["compact"])

    def test_adaptive_minimum_size_fits_small_work_areas(self):
        self.assertEqual(window_modes.adaptive_minimum_size(QRect(0, 0, 1920, 1040)), (1120, 720))
        self.assertEqual(window_modes.adaptive_minimum_size(QRect(0, 0, 1536, 824)), (1120, 720))
        self.assertEqual(window_modes.adaptive_minimum_size(QRect(0, 0, 1280, 680)), (1120, 680))
        self.assertEqual(window_modes.adaptive_minimum_size(QRect(0, 0, 1097, 585)), (1097, 585))
        self.assertEqual(window_modes.adaptive_minimum_size(QRect(0, 0, 960, 500)), (960, 500))
        self.assertEqual(window_modes.adaptive_minimum_size(QRect(0, 0, 0, 0)), (1, 1))

    def test_windowed_client_rect_with_frame_margins_is_centered(self):
        avail = QRect(0, 0, 1920, 1040)
        client, minimum = window_modes.windowed_client_rect("normal", avail, (8, 31, 8, 8))
        self.assertEqual(client, QRect(270, 86, 1380, 890))
        self.assertEqual(minimum, (1120, 720))
        outer = QRect(client.x() - 8, client.y() - 31, client.width() + 16, client.height() + 39)
        self.assertEqual(outer, QRect(262, 55, 1396, 929))
        # The outer frame (client + native margins) is centered in the work area (±1 px rounding).
        self.assertLessEqual(abs((outer.x() - avail.x()) - (avail.x() + avail.width() - (outer.x() + outer.width()))), 1)
        self.assertLessEqual(abs((outer.y() - avail.y()) - (avail.y() + avail.height() - (outer.y() + outer.height()))), 1)

    def test_windowed_client_rect_high_dpi_125_to_200_percent(self):
        margins = (8, 31, 8, 8)
        left, top, right, bottom = margins
        # Typical 1920×1080 panel with Windows display scaling 125 / 150 / 175 / 200% and a
        # taskbar: logical work area = physical pixels / scale (e.g. 1536×824 at 125%).
        cases = {
            "125%": QRect(0, 0, 1536, 824),
            "150%": QRect(0, 0, 1280, 680),
            "175%": QRect(0, 0, 1097, 585),
            "200%": QRect(0, 0, 960, 500),
        }
        for scale, avail in cases.items():
            for mode in ("normal", "compact"):
                target = window_modes.windowed_rect(mode, avail)
                client, minimum = window_modes.windowed_client_rect(mode, avail, margins)
                outer = QRect(client.x() - left, client.y() - top,
                              client.width() + left + right, client.height() + top + bottom)
                self.assertTrue(avail.contains(outer), (scale, mode, outer))
                self.assertEqual(outer.width(), min(target.width() + left + right, avail.width()),
                                 (scale, mode))
                self.assertEqual(outer.height(), min(target.height() + top + bottom, avail.height()),
                                 (scale, mode))
                gap_left = outer.x() - avail.x()
                gap_right = avail.x() + avail.width() - (outer.x() + outer.width())
                self.assertLessEqual(abs(gap_left - gap_right), 1, (scale, mode))
                gap_top = outer.y() - avail.y()
                gap_bottom = avail.y() + avail.height() - (outer.y() + outer.height())
                self.assertLessEqual(abs(gap_top - gap_bottom), 1, (scale, mode))
                self.assertGreaterEqual(client.width(), minimum[0], (scale, mode))
                self.assertGreaterEqual(client.height(), minimum[1], (scale, mode))
                self.assertLessEqual(minimum[0], window_modes.NORMAL_MIN_WIDTH, (scale, mode))
                self.assertLessEqual(minimum[1], window_modes.NORMAL_MIN_HEIGHT, (scale, mode))

        # 125–150%: the normal window keeps its preset width; only the height is reduced.
        client_125, min_125 = window_modes.windowed_client_rect("normal", cases["125%"], margins)
        self.assertEqual((client_125.width(), min_125), (1380, (1120, 720)))
        self.assertEqual(client_125.height(), 824 - top - bottom)
        client_150, min_150 = window_modes.windowed_client_rect("normal", cases["150%"], margins)
        self.assertEqual(client_150, QRect(8, 31, 1264, 641))
        self.assertEqual(min_150, (1120, 641))
        # 200%: even the minimum 1120×720 no longer fits and is lowered to the work area.
        client_200, min_200 = window_modes.windowed_client_rect("normal", cases["200%"], margins)
        self.assertEqual(client_200, QRect(8, 31, 944, 461))
        self.assertEqual(min_200, (944, 461))
        client_200c, min_200c = window_modes.windowed_client_rect("compact", cases["200%"], margins)
        self.assertEqual(client_200c, client_200)
        self.assertEqual(min_200c, (944, 461))

    def test_windowed_client_rect_with_odd_work_area_origin(self):
        avail = QRect(100, 50, 1024, 728)
        client, minimum = window_modes.windowed_client_rect("normal", avail, (8, 31, 8, 8))
        self.assertEqual(client, QRect(108, 81, 1008, 689))
        self.assertEqual(minimum, (1008, 689))
        self.assertEqual(window_modes.windowed_client_rect("normal", avail), (avail, (1024, 720)))

    def test_windowed_client_rect_tiny_work_area_never_invalid(self):
        avail = QRect(0, 0, 10, 20)
        client, minimum = window_modes.windowed_client_rect("normal", avail, (8, 31, 8, 8))
        self.assertEqual((client.width(), client.height()), (1, 1))
        self.assertEqual(minimum, (1, 1))
        self.assertTrue(client.isValid())
        # Negative margins are treated as zero.
        self.assertEqual(window_modes.windowed_client_rect("normal", QRect(0, 0, 1920, 1040),
                                                           (-5, -5, -5, -5)),
                         (QRect(270, 75, 1380, 890), (1120, 720)))


# ---------------------------------------------------------------------------
# Settings page
# ---------------------------------------------------------------------------

class FakeMain:
    def __init__(self, cfg: dict):
        self.config = cfg
        self.applied: list[tuple] = []
        self.toasts: list[tuple[str, str]] = []

    def apply_config(self, restart_title: bool = False, initial: bool = False):
        self.applied.append((self.config.get("window_mode"), restart_title))

    def notify(self, text: str, tone: str = "ok"):
        self.toasts.append((text, tone))

    def relaunch_as_admin(self):
        pass


class WindowModeSettingsUiTests(WindowModeTestBase):
    def _make_page(self, cfg: dict | None = None) -> tuple[FakeMain, SettingsPage]:
        main = FakeMain(dict(config.DEFAULTS) if cfg is None else dict(cfg))
        return main, SettingsPage(main)

    def test_controls_show_current_window_mode(self):
        main, page = self._make_page()
        self.assertEqual(
            [page.window_combo.itemData(i) for i in range(page.window_combo.count())],
            list(config.WINDOW_MODE_IDS),
        )
        self.assertEqual(
            [page.window_combo.itemText(i) for i in range(page.window_combo.count())],
            [window_modes.WINDOW_MODE_LABELS[key] for key in config.WINDOW_MODE_IDS],
        )
        self.assertEqual(page.window_combo.currentData(), "normal")
        self.assertEqual(page.window_combo.currentText(), "Обычное окно")
        self.assertEqual(page.window_hint.text(), window_modes.WINDOW_MODE_HINTS["normal"])
        self.assertEqual(page.window_hint.objectName(), "dim")
        self.assertIn("основном мониторе", page.window_combo.toolTip())
        self.assertEqual(main.applied, [])

    def test_choosing_mode_applies_live_and_persists(self):
        main, page = self._make_page()
        changes = 0
        for key in config.WINDOW_MODE_IDS[1:]:
            idx = page.window_combo.findData(key)
            self.assertGreaterEqual(idx, 0, key)
            page.window_combo.setCurrentIndex(idx)
            changes += 1
            self.assertEqual(main.config["window_mode"], key)
            self.assertEqual(main.applied[-1], (key, False))
            self.assertEqual(len(main.applied), changes)
            self.assertEqual(config.load_config()["window_mode"], key)
            self.assertEqual(page.window_hint.text(), window_modes.WINDOW_MODE_HINTS[key])
        page.window_combo.setCurrentIndex(page.window_combo.findData("normal"))
        self.assertEqual(main.config["window_mode"], "normal")
        self.assertEqual(config.load_config()["window_mode"], "normal")
        self.assertEqual(page.window_hint.text(), window_modes.WINDOW_MODE_HINTS["normal"])
        self.assertEqual(main.toasts, [])

    def test_same_mode_does_not_trigger_redundant_saves(self):
        main, page = self._make_page()
        page.window_combo.setCurrentIndex(page.window_combo.findData("normal"))
        page._on_window_mode_changed(page.window_combo.currentIndex())
        self.assertEqual(main.applied, [])

        page.window_combo.setCurrentIndex(page.window_combo.findData("left"))
        self.assertEqual(len(main.applied), 1)
        page._on_window_mode_changed(page.window_combo.currentIndex())
        self.assertEqual(len(main.applied), 1)

    def test_sync_reflects_external_config_change(self):
        main, page = self._make_page()
        main.config["window_mode"] = "bottom_right"
        page.on_show()
        self.assertEqual(page.window_combo.currentData(), "bottom_right")
        self.assertEqual(page.window_combo.currentText(), window_modes.WINDOW_MODE_LABELS["bottom_right"])
        self.assertEqual(page.window_hint.text(), window_modes.WINDOW_MODE_HINTS["bottom_right"])
        self.assertEqual(main.applied, [], "синхронизация контролов не должна применять режим повторно")

    def test_unknown_saved_mode_falls_back_to_normal(self):
        main, page = self._make_page(dict(config.DEFAULTS, window_mode="bogus-mode"))
        self.assertEqual(page.window_combo.currentData(), "normal")
        self.assertEqual(page.window_hint.text(), window_modes.WINDOW_MODE_HINTS["normal"])
        self.assertEqual(main.applied, [])
        page.window_combo.setCurrentIndex(page.window_combo.findData("right"))
        self.assertEqual(main.config["window_mode"], "right")
        self.assertEqual(config.load_config()["window_mode"], "right")

    def test_reset_restores_normal_mode(self):
        cfg = dict(config.DEFAULTS, window_mode="fullscreen", theme="crimson", accent="red")
        main, page = self._make_page(cfg)
        with mock.patch.object(settings_page_module, "confirm", return_value=True):
            page._reset()
        self.assertEqual(main.config["window_mode"], "normal")
        self.assertEqual(page.window_combo.currentData(), "normal")
        self.assertEqual(page.window_hint.text(), window_modes.WINDOW_MODE_HINTS["normal"])
        self.assertEqual(main.applied[-1], ("normal", True))
        self.assertEqual(main.toasts[-1], ("Настройки сброшены", "ok"))
        self.assertEqual(config.load_config()["window_mode"], "normal")

    def test_reset_cancelled_keeps_window_mode(self):
        main, page = self._make_page(dict(config.DEFAULTS, window_mode="top"))
        with mock.patch.object(settings_page_module, "confirm", return_value=False):
            page._reset()
        self.assertEqual(main.config["window_mode"], "top")
        self.assertEqual(page.window_combo.currentData(), "top")


# ---------------------------------------------------------------------------
# MainWindow behaviour
# ---------------------------------------------------------------------------

class MainWindowModeTests(WindowModeTestBase):
    def setUp(self):
        super().setUp()
        self.avail = QRect(0, 0, 1920, 1040)
        geo_patcher = mock.patch.object(window_modes, "primary_available_geometry", return_value=self.avail)
        geo_patcher.start()
        self.addCleanup(geo_patcher.stop)

    def _make_window(self, cfg: dict | None = None) -> MainWindow:
        data = dict(config.DEFAULTS) if cfg is None else dict(cfg)
        with mock.patch.object(MainWindow, "navigate", return_value=None):
            win = MainWindow(data)
        self.addCleanup(self._dispose_window, win)
        return win

    @staticmethod
    def _dispose_window(win: MainWindow):
        win.close()
        QApplication.processEvents()
        win.deleteLater()
        QApplication.processEvents()

    def _pump(self, times: int = 3):
        for _ in range(times):
            QApplication.processEvents()

    def test_initial_normal_mode_geometry(self):
        win = self._make_window()
        self.assertEqual(win._window_mode, "normal")
        self.assertEqual(win.geometry(), QRect(270, 75, 1380, 890))
        self.assertEqual(win.minimumSize(), QSize(1120, 720))
        win.show_with_mode()
        self._pump()
        self.assertTrue(win.isVisible())
        self.assertFalse(win.isMaximized())
        self.assertFalse(win.isFullScreen())
        self.assertEqual(win.geometry(), QRect(270, 75, 1380, 890))

    def test_initial_compact_mode_geometry(self):
        win = self._make_window(dict(config.DEFAULTS, window_mode="compact"))
        self.assertEqual(win._window_mode, "compact")
        self.assertEqual(win.geometry(), QRect(385, 150, 1150, 740))
        self.assertEqual(win.minimumSize(), QSize(1120, 720))
        win.show_with_mode()
        self._pump()
        self.assertTrue(win.isVisible())
        self.assertFalse(win.isMaximized())
        self.assertFalse(win.isFullScreen())
        self.assertEqual(win.geometry(), QRect(385, 150, 1150, 740))
        self.assertEqual(win.minimumSize(), QSize(1120, 720))

    def test_initial_snap_mode_geometry_and_adaptive_minimum(self):
        win = self._make_window(dict(config.DEFAULTS, window_mode="top_left"))
        self.assertEqual(win._window_mode, "top_left")
        # Offscreen QPA may shift a hidden top-level window slightly inside its frame;
        # the exact snapped rectangle is applied again by show_with_mode().
        self.assertEqual(win.size(), QSize(960, 520))
        self.assertEqual(win.minimumSize(), QSize(960, 520))
        win.show_with_mode()
        self._pump()
        self.assertTrue(win.isVisible())
        self.assertFalse(win.isMaximized())
        self.assertFalse(win.isFullScreen())
        # The outer frame (including the title bar) occupies the exact quarter of the work area.
        self.assertEqual(win.frameGeometry(), QRect(0, 0, 960, 520))
        self.assertEqual(win.minimumSize(), win.size())
        self.assertLessEqual(win.width(), 960)
        self.assertLessEqual(win.height(), 520)

    def test_initial_maximized_mode_shows_maximized(self):
        win = self._make_window(dict(config.DEFAULTS, window_mode="maximized"))
        self.assertEqual(win._window_mode, "maximized")
        self.assertFalse(win.isVisible())
        win.show_with_mode()
        self._pump()
        self.assertTrue(win.isVisible())
        self.assertTrue(win.isMaximized())
        self.assertFalse(win.isFullScreen())

    def test_initial_fullscreen_mode_shows_fullscreen(self):
        win = self._make_window(dict(config.DEFAULTS, window_mode="fullscreen"))
        self.assertEqual(win._window_mode, "fullscreen")
        self.assertFalse(win.isVisible())
        win.show_with_mode()
        self._pump()
        self.assertTrue(win.isVisible())
        self.assertTrue(win.isFullScreen())

    def test_runtime_switch_applies_all_modes_immediately(self):
        win = self._make_window()
        win.show_with_mode()
        self._pump()
        expected_rects = {m: window_modes.snap_rect(m, self.avail) for m in window_modes.SNAP_MODES}
        for mode in config.WINDOW_MODE_IDS[1:]:
            win.config["window_mode"] = mode
            win.apply_config()
            self._pump(5)
            self.assertEqual(win._window_mode, mode, mode)
            self.assertTrue(win.isVisible(), mode)
            if mode == "maximized":
                self.assertTrue(win.isMaximized(), mode)
                self.assertFalse(win.isFullScreen(), mode)
            elif mode == "fullscreen":
                self.assertTrue(win.isFullScreen(), mode)
            elif mode in expected_rects:
                self.assertFalse(win.isMaximized(), mode)
                self.assertFalse(win.isFullScreen(), mode)
                self.assertEqual(win.frameGeometry(), expected_rects[mode], mode)
                self.assertEqual(
                    win.minimumSize(),
                    QSize(min(1120, win.width()), min(720, win.height())),
                    mode,
                )
            else:  # normal / compact
                self.assertFalse(win.isMaximized(), mode)
                self.assertFalse(win.isFullScreen(), mode)
                self.assertEqual(win.geometry(), window_modes.windowed_rect(mode, self.avail), mode)
                self.assertEqual(win.minimumSize(), QSize(1120, 720), mode)

    def test_unknown_mode_falls_back_to_normal(self):
        win = self._make_window(dict(config.DEFAULTS, window_mode="bogus"))
        self.assertEqual(win._window_mode, "normal")
        self.assertEqual(win.geometry(), QRect(270, 75, 1380, 890))
        self.assertEqual(win.minimumSize(), QSize(1120, 720))

    def test_unrelated_apply_keeps_manual_normal_geometry(self):
        win = self._make_window()
        win.show_with_mode()
        self._pump()
        manual = QRect(150, 120, 1300, 800)
        win.setGeometry(manual)
        self._pump()
        win.config["theme"] = "midnight"
        win.apply_config()
        self._pump()
        self.assertEqual(win._window_mode, "normal")
        self.assertEqual(win.geometry(), manual)
        self.assertFalse(win.isMaximized())
        self.assertFalse(win.isFullScreen())

    def test_always_on_top_preserves_snap_and_fullscreen(self):
        win = self._make_window(dict(config.DEFAULTS, window_mode="left"))
        win.show_with_mode()
        self._pump()
        win.config["always_on_top"] = True
        win.apply_config()
        self._pump(5)
        self.assertTrue(bool(win.windowFlags() & Qt.WindowStaysOnTopHint))
        self.assertTrue(win.isVisible())
        self.assertFalse(win.isMaximized())
        self.assertFalse(win.isFullScreen())
        self.assertEqual(win.frameGeometry(), QRect(0, 0, 960, 1040))

        win.config["window_mode"] = "fullscreen"
        win.apply_config()
        self._pump(5)
        self.assertTrue(win.isFullScreen())
        win.config["always_on_top"] = False
        win.apply_config()
        self._pump(5)
        self.assertFalse(bool(win.windowFlags() & Qt.WindowStaysOnTopHint))
        self.assertTrue(win.isVisible())
        self.assertTrue(win.isFullScreen())

    def test_close_saves_selected_window_mode(self):
        win = self._make_window(dict(config.DEFAULTS, window_mode="bottom"))
        win.close()
        self._pump()
        self.assertEqual(config.load_config()["window_mode"], "bottom")

    def test_high_dpi_narrow_work_areas_keep_window_on_screen(self):
        margins = (8, 31, 8, 8)
        left, top, right, bottom = margins
        for avail in (QRect(0, 0, 1536, 824), QRect(0, 0, 1280, 680),
                      QRect(0, 0, 1097, 585), QRect(0, 0, 960, 500)):
            with mock.patch.object(window_modes, "primary_available_geometry", return_value=avail), \
                    mock.patch.object(MainWindow, "_frame_margins", return_value=margins):
                win = self._make_window()
                win.show_with_mode()
                self._pump()
                geo = win.geometry()
                outer = QRect(geo.x() - left, geo.y() - top,
                              geo.width() + left + right, geo.height() + top + bottom)
                self.assertTrue(avail.contains(outer), (avail, geo, outer))
                self.assertGreaterEqual(geo.x(), avail.x())
                self.assertGreaterEqual(geo.y(), avail.y())
                self.assertLessEqual(win.minimumWidth(), geo.width(), avail)
                self.assertLessEqual(win.minimumHeight(), geo.height(), avail)
                self.assertEqual(win.minimumWidth(), min(1120, geo.width()), avail)
                self.assertEqual(win.minimumHeight(), min(720, geo.height()), avail)
                self.assertTrue(win.isVisible(), avail)
                self.assertFalse(win.isMaximized(), avail)
                self.assertFalse(win.isFullScreen(), avail)

    def test_high_dpi_maximized_minimum_size_is_adaptive(self):
        avail = QRect(0, 0, 960, 500)
        with mock.patch.object(window_modes, "primary_available_geometry", return_value=avail):
            win = self._make_window(dict(config.DEFAULTS, window_mode="maximized"))
            self.assertEqual(win.minimumSize(), QSize(960, 500))
            win.config["window_mode"] = "fullscreen"
            win.apply_config()
            self._pump()
            self.assertEqual(win.minimumSize(), QSize(960, 500))

    def test_manual_resize_after_show_is_not_overridden_by_refit(self):
        win = self._make_window()
        win.show_with_mode()
        self._pump()
        manual = QRect(160, 130, 1280, 790)
        win.setGeometry(manual)
        self._pump(5)
        self.assertEqual(win.geometry(), manual)
        win.config["accent"] = "cyan"
        win.apply_config()
        self._pump(5)
        self.assertEqual(win.geometry(), manual)


if __name__ == "__main__":
    unittest.main()
