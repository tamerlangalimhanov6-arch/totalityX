"""Tests for quick section navigation: Ctrl+K palette, keywords and Ctrl+PgUp/PgDn shortcuts.

Run:
    .venv\\Scripts\\python.exe -m unittest tests.test_quick_nav -v
"""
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
_SESSION_DATA = tempfile.mkdtemp(prefix="totalityx_quicknav_tests_")
os.environ["TOTALITYX_DATA_DIR"] = _SESSION_DATA

from PySide6.QtCore import QRect, Qt  # noqa: E402
from PySide6.QtGui import QPalette  # noqa: E402
from PySide6.QtTest import QTest  # noqa: E402
from PySide6.QtWidgets import QApplication, QDialog, QLabel  # noqa: E402

from totalityx.core import config  # noqa: E402
from totalityx.ui import main_window as main_window_module  # noqa: E402
from totalityx.ui import window_modes  # noqa: E402
from totalityx.ui.main_window import (  # noqa: E402
    NAV, PAGE_KEYWORDS, PAGES, MainWindow, build_nav_entries,
)
from totalityx.ui.quick_nav import (  # noqa: E402
    EMPTY_TEXT, NavEntry, QuickNavDialog, filter_entries, normalize_text,
)

_APP = QApplication.instance() or QApplication([])


def tearDownModule():
    import logging

    root = logging.getLogger("totalityx")
    for handler in list(root.handlers):
        handler.close()
        root.removeHandler(handler)
    shutil.rmtree(_SESSION_DATA, ignore_errors=True)


def _entry(page_id: str, title: str, section: str = "", keywords: str = "", icon: str = "•") -> NavEntry:
    return NavEntry(page_id, title, icon, section, keywords)


# ---------------------------------------------------------------------------
# Filtering and keywords
# ---------------------------------------------------------------------------

class QuickNavFilterTests(unittest.TestCase):
    def test_normalize_text_folds_case_yo_and_hyphens(self):
        self.assertEqual(normalize_text("  Ёжик  ЁЛКА "), "ежик елка")
        self.assertEqual(normalize_text("Анти-баннер"), "анти баннер")
        self.assertEqual(normalize_text(None), "")
        self.assertEqual(normalize_text("  много   пробелов  "), "много пробелов")

    def test_empty_query_returns_all_entries_in_order(self):
        entries = [_entry("a", "Альфа"), _entry("b", "Бета"), _entry("c", "Гамма")]
        self.assertEqual(filter_entries(entries, ""), entries)
        self.assertEqual(filter_entries(entries, "   "), entries)
        self.assertEqual(filter_entries([], "что угодно"), [])

    def test_matching_is_case_insensitive_and_yo_tolerant(self):
        entries = [_entry("tree", "Ёлка", keywords="новый год"), _entry("scan", "Сканер", keywords="вирусы")]
        self.assertEqual([e.page_id for e in filter_entries(entries, "ЕЛКА")], ["tree"])
        self.assertEqual([e.page_id for e in filter_entries(entries, "елка")], ["tree"])
        self.assertEqual([e.page_id for e in filter_entries(entries, "новый")], ["tree"])
        self.assertEqual([e.page_id for e in filter_entries(entries, "скан")], ["scan"])
        self.assertEqual(filter_entries(entries, "несуществующее"), [])

    def test_prefix_matching_does_not_match_middle_of_a_word(self):
        entries = [
            _entry("dash", "Обзор", section="ГЛАВНОЕ", keywords="система защита"),
            _entry("settings", "Настройки", section="ПРОЧЕЕ", keywords="тема шрифт"),
        ]
        self.assertEqual([e.page_id for e in filter_entries(entries, "тема")], ["settings"])
        self.assertEqual([e.page_id for e in filter_entries(entries, "систем")], ["dash"])

    def test_all_query_words_are_required(self):
        entries = [
            _entry("filecheck", "Проверка файла", keywords="отчёт хэш"),
            _entry("checkup", "Быстрая проверка", keywords="исправить политики"),
        ]
        self.assertEqual([e.page_id for e in filter_entries(entries, "проверка файла")], ["filecheck"])
        self.assertEqual([e.page_id for e in filter_entries(entries, "быстрая проверка")], ["checkup"])
        self.assertEqual([e.page_id for e in filter_entries(entries, "быстрая файла")], [])
        self.assertEqual([e.page_id for e in filter_entries(entries, "проверка отчёт")], ["filecheck"])

    def test_results_are_ranked_by_title_then_section_then_keywords(self):
        entries = [
            _entry("kw1", "Другое", keywords="сеть"),
            _entry("kw2", "Ещё одно", keywords="сеть"),
            _entry("section", "Другое", section="СЕТЬ"),
            _entry("contains", "Локальная сеть"),
            _entry("starts", "Сеть и hosts"),
            _entry("exact", "Сеть"),
        ]
        ids = [e.page_id for e in filter_entries(entries, "сеть")]
        self.assertEqual(ids, ["exact", "starts", "contains", "section", "kw1", "kw2"])

    def test_hyphenated_titles_match_each_part(self):
        entries = [_entry("antiban", "Анти-баннер", section="ОБСЛУЖИВАНИЕ")]
        self.assertEqual([e.page_id for e in filter_entries(entries, "баннер")], ["antiban"])
        self.assertEqual([e.page_id for e in filter_entries(entries, "анти-баннер")], ["antiban"])
        self.assertEqual([e.page_id for e in filter_entries(entries, "анти баннер")], ["antiban"])

    def test_keywords_cover_every_page(self):
        self.assertEqual(set(PAGE_KEYWORDS), set(PAGES))
        for page_id, words in PAGE_KEYWORDS.items():
            self.assertTrue(words.strip(), page_id)

    def test_build_nav_entries_follows_sidebar_order_and_sections(self):
        entries = build_nav_entries()
        order = [value for kind, value in NAV if kind == "page"]
        self.assertEqual([e.page_id for e in entries], order)
        self.assertEqual(len(entries), 15)
        sections = {e.page_id: e.section for e in entries}
        self.assertEqual(sections["dashboard"], "ГЛАВНОЕ")
        self.assertEqual(sections["processes"], "СИСТЕМА")
        self.assertEqual(sections["network"], "ОБСЛУЖИВАНИЕ")
        self.assertEqual(sections["settings"], "ПРОЧЕЕ")
        for entry in entries:
            title, icon, _cls = PAGES[entry.page_id]
            self.assertEqual((entry.title, entry.icon), (title, icon), entry.page_id)
            self.assertTrue(entry.section, entry.page_id)

    def test_search_real_sections_by_title_and_keywords(self):
        entries = build_nav_entries()

        def ids(query: str) -> list[str]:
            return [e.page_id for e in filter_entries(entries, query)]

        self.assertEqual(ids("журнал"), ["journal"])
        self.assertEqual(ids("настройки"), ["settings"])
        self.assertEqual(ids("сканер"), ["scanner"])
        self.assertEqual(ids("mbr"), ["mbr"])
        self.assertEqual(ids("вирус"), ["scanner"])
        self.assertEqual(ids("тема"), ["settings"])
        self.assertEqual(ids("обновления"), ["settings"])
        self.assertEqual(ids("отчёт"), ["filecheck"])
        self.assertEqual(ids("выполнить команду"), ["tools"])
        self.assertEqual(ids("hosts")[0], "network")
        self.assertIn("checkup", ids("hosts"))
        self.assertEqual(len(ids("")), 15)


# ---------------------------------------------------------------------------
# Dialog behaviour
# ---------------------------------------------------------------------------

class QuickNavDialogTests(unittest.TestCase):
    def _make_dialog(self, current_page: str | None = "scanner") -> QuickNavDialog:
        dialog = QuickNavDialog(build_nav_entries(), current_page=current_page)
        self.addCleanup(dialog.deleteLater)
        dialog.show()
        QApplication.processEvents()
        return dialog

    def test_opens_with_all_sections_and_first_row_selected(self):
        dialog = self._make_dialog()
        order = [value for kind, value in NAV if kind == "page"]
        self.assertEqual(dialog.visible_page_ids(), order)
        self.assertEqual(dialog.list.count(), 15)
        self.assertEqual(dialog.list.currentRow(), 0)
        self.assertIsNone(dialog.selected_page)
        self.assertEqual(dialog.windowTitle(), "Переход к разделу")
        self.assertTrue(dialog.isModal())
        self.assertEqual(dialog.input.placeholderText(), "Поиск раздела: название или ключевое слово…")
        self.assertIn("Enter", dialog.hint.text())
        self.assertIn("Esc", dialog.hint.text())

    def test_current_page_row_is_marked_and_section_label_shown(self):
        dialog = self._make_dialog(current_page="scanner")
        order = [value for kind, value in NAV if kind == "page"]
        scanner_row = order.index("scanner")
        labels = [lbl.text() for lbl in dialog.list.itemWidget(dialog.list.item(scanner_row)).findChildren(QLabel)]
        self.assertIn("открыт", labels)
        self.assertIn("Сканер", labels)
        dash_labels = [lbl.text() for lbl in dialog.list.itemWidget(dialog.list.item(0)).findChildren(QLabel)]
        self.assertIn("ГЛАВНОЕ", dash_labels)
        self.assertNotIn("открыт", dash_labels)

    def test_typing_filters_and_enter_opens_first_match(self):
        dialog = self._make_dialog()
        dialog.input.setText("журнал")
        QApplication.processEvents()
        self.assertEqual(dialog.visible_page_ids(), ["journal"])
        self.assertEqual(dialog.list.currentRow(), 0)
        QTest.keyClick(dialog.input, Qt.Key_Return)
        QApplication.processEvents()
        self.assertEqual(dialog.selected_page, "journal")
        self.assertEqual(dialog.result(), QDialog.Accepted)

    def test_empty_result_shows_placeholder_and_enter_does_nothing(self):
        dialog = self._make_dialog()
        dialog.input.setText("такого-раздела-нет")
        QApplication.processEvents()
        self.assertEqual(dialog.visible_page_ids(), [])
        self.assertEqual(dialog.list.count(), 1)
        self.assertEqual(dialog.list.item(0).text(), EMPTY_TEXT)
        self.assertEqual(dialog.list.item(0).flags(), Qt.NoItemFlags)
        self.assertEqual(dialog.list.currentRow(), -1)
        QTest.keyClick(dialog.input, Qt.Key_Return)
        QApplication.processEvents()
        self.assertIsNone(dialog.selected_page)
        self.assertNotEqual(dialog.result(), QDialog.Accepted)

        dialog.input.setText("")
        QApplication.processEvents()
        self.assertEqual(len(dialog.visible_page_ids()), 15)
        self.assertEqual(dialog.list.currentRow(), 0)
        dialog.input.setText("журнал")
        QApplication.processEvents()
        QTest.keyClick(dialog.input, Qt.Key_Return)
        self.assertEqual(dialog.selected_page, "journal")

    def test_arrow_and_page_keys_move_selection_with_wrapping(self):
        dialog = self._make_dialog()
        QTest.keyClick(dialog.input, Qt.Key_Down)
        self.assertEqual(dialog.list.currentRow(), 1)
        QTest.keyClick(dialog.input, Qt.Key_Up)
        self.assertEqual(dialog.list.currentRow(), 0)
        QTest.keyClick(dialog.input, Qt.Key_Up)
        self.assertEqual(dialog.list.currentRow(), 14)
        QTest.keyClick(dialog.input, Qt.Key_Down)
        self.assertEqual(dialog.list.currentRow(), 0)
        QTest.keyClick(dialog.input, Qt.Key_PageDown)
        self.assertEqual(dialog.list.currentRow(), 5)
        QTest.keyClick(dialog.input, Qt.Key_PageUp)
        self.assertEqual(dialog.list.currentRow(), 0)
        QTest.keyClick(dialog.input, Qt.Key_PageUp)
        self.assertEqual(dialog.list.currentRow(), 10)
        QTest.keyClick(dialog.input, Qt.Key_Return)
        self.assertEqual(dialog.selected_page, dialog.visible_page_ids()[10])
        self.assertEqual(dialog.selected_page, "mbr")

    def test_enter_opens_highlighted_filtered_entry(self):
        dialog = self._make_dialog()
        dialog.input.setText("hosts")
        QApplication.processEvents()
        self.assertEqual(dialog.visible_page_ids(), ["network", "checkup"])
        QTest.keyClick(dialog.input, Qt.Key_Down)
        self.assertEqual(dialog.list.currentRow(), 1)
        QTest.keyClick(dialog.input, Qt.Key_Return)
        self.assertEqual(dialog.selected_page, "checkup")

    def test_double_click_opens_entry(self):
        dialog = self._make_dialog()
        item = dialog.list.item(3)
        dialog.list.itemDoubleClicked.emit(item)
        QApplication.processEvents()
        self.assertEqual(dialog.selected_page, dialog.visible_page_ids()[3])
        self.assertEqual(dialog.result(), QDialog.Accepted)

    def test_escape_rejects_dialog_without_selection(self):
        dialog = self._make_dialog()
        QTest.keyClick(dialog, Qt.Key_Escape)
        QApplication.processEvents()
        self.assertEqual(dialog.result(), QDialog.Rejected)
        self.assertIsNone(dialog.selected_page)

    def test_empty_entry_list_does_not_crash(self):
        dialog = QuickNavDialog([], current_page=None)
        self.addCleanup(dialog.deleteLater)
        dialog.show()
        QApplication.processEvents()
        self.assertEqual(dialog.visible_page_ids(), [])
        self.assertEqual(dialog.list.count(), 1)
        self.assertEqual(dialog.list.item(0).text(), EMPTY_TEXT)
        QTest.keyClick(dialog.input, Qt.Key_Down)
        QTest.keyClick(dialog.input, Qt.Key_Up)
        QTest.keyClick(dialog.input, Qt.Key_PageDown)
        QTest.keyClick(dialog.input, Qt.Key_Return)
        self.assertIsNone(dialog.selected_page)


# ---------------------------------------------------------------------------
# MainWindow: shortcuts, Ctrl+PgUp/PgDn and Ctrl+K wiring
# ---------------------------------------------------------------------------

class MainWindowQuickNavTests(unittest.TestCase):
    def setUp(self):
        self._old_env = os.environ.get("TOTALITYX_DATA_DIR")
        self.data_dir = tempfile.mkdtemp(prefix="totalityx_quicknav_")
        os.environ["TOTALITYX_DATA_DIR"] = self.data_dir
        self.addCleanup(self._restore_env)
        old_style = _APP.styleSheet()
        old_palette = QPalette(_APP.palette())
        self.addCleanup(lambda: _APP.setStyleSheet(old_style))
        self.addCleanup(lambda: _APP.setPalette(old_palette))
        geo_patcher = mock.patch.object(window_modes, "primary_available_geometry",
                                        return_value=QRect(0, 0, 1920, 1040))
        geo_patcher.start()
        self.addCleanup(geo_patcher.stop)

    def _restore_env(self):
        if self._old_env is None:
            os.environ.pop("TOTALITYX_DATA_DIR", None)
        else:
            os.environ["TOTALITYX_DATA_DIR"] = self._old_env
        shutil.rmtree(self.data_dir, ignore_errors=True)

    def _make_window(self) -> MainWindow:
        with mock.patch.object(MainWindow, "navigate", return_value=None):
            win = MainWindow(dict(config.DEFAULTS))
        self.addCleanup(self._dispose_window, win)
        return win

    @staticmethod
    def _dispose_window(win: MainWindow):
        win.close()
        QApplication.processEvents()
        win.deleteLater()
        QApplication.processEvents()

    def test_sidebar_has_quick_search_button(self):
        win = self._make_window()
        self.assertEqual(win.quick_nav_btn.objectName(), "quickNavButton")
        self.assertIn("Ctrl+K", win.quick_nav_btn.toolTip())
        self.assertEqual(win.quick_nav_btn.accessibleName(), "Поиск разделов")
        labels = [lbl.text() for lbl in win.quick_nav_btn.findChildren(QLabel)]
        self.assertIn("Ctrl+K", labels)
        self.assertTrue(any("Поиск разделов" in text for text in labels))
        self.assertEqual(win.quick_nav_btn.minimumHeight(), 34)

    def test_shortcuts_are_registered_with_expected_keys(self):
        win = self._make_window()
        self.assertEqual(win.quick_nav_shortcut.key().toString(), "Ctrl+K")
        self.assertEqual(win.prev_page_shortcut.key().toString(), "Ctrl+PgUp")
        self.assertEqual(win.next_page_shortcut.key().toString(), "Ctrl+PgDown")
        for shortcut in (win.quick_nav_shortcut, win.prev_page_shortcut, win.next_page_shortcut):
            self.assertEqual(shortcut.context(), Qt.WindowShortcut)
            self.assertTrue(shortcut.isEnabled())

    def test_shortcut_activation_calls_navigation_methods(self):
        with mock.patch.object(MainWindow, "navigate", return_value=None), \
                mock.patch.object(MainWindow, "open_quick_nav") as open_mock, \
                mock.patch.object(MainWindow, "navigate_prev") as prev_mock, \
                mock.patch.object(MainWindow, "navigate_next") as next_mock:
            win = MainWindow(dict(config.DEFAULTS))
            self.addCleanup(self._dispose_window, win)
            win.quick_nav_shortcut.activated.emit()
            win.prev_page_shortcut.activated.emit()
            win.next_page_shortcut.activated.emit()
        self.assertEqual(open_mock.call_count, 1)
        self.assertEqual(prev_mock.call_count, 1)
        self.assertEqual(next_mock.call_count, 1)

    def test_quick_button_click_opens_palette(self):
        with mock.patch.object(MainWindow, "navigate", return_value=None), \
                mock.patch.object(MainWindow, "open_quick_nav") as open_mock:
            win = MainWindow(dict(config.DEFAULTS))
            self.addCleanup(self._dispose_window, win)
            win.quick_nav_btn.click()
        self.assertEqual(open_mock.call_count, 1)

    def test_prev_next_cycle_all_sections_with_wrapping(self):
        win = self._make_window()
        order = [value for kind, value in NAV if kind == "page"]
        visited: list[str] = []

        def fake_navigate(page_id: str):
            visited.append(page_id)
            win._current_page_id = page_id

        win.navigate = fake_navigate
        # No current page yet: next opens the first section, previous opens the last one.
        win.navigate_next()
        self.assertEqual(visited[-1], "dashboard")
        win._current_page_id = None
        win.navigate_prev()
        self.assertEqual(visited[-1], "settings")
        win.navigate_prev()
        self.assertEqual(visited[-1], "journal")
        win._current_page_id = "settings"
        win.navigate_next()
        self.assertEqual(visited[-1], "dashboard")

        visited.clear()
        win._current_page_id = "dashboard"
        for _ in range(len(order)):
            win.navigate_next()
        self.assertEqual(visited, order[1:] + ["dashboard"])

        visited.clear()
        win._current_page_id = "dashboard"
        for _ in range(len(order)):
            win.navigate_prev()
        self.assertEqual(visited, order[::-1][:-1] + ["dashboard"])

        win._current_page_id = "ghost"
        win.navigate_next()
        self.assertEqual(visited[-1], "dashboard")

    def test_real_navigate_updates_current_page(self):
        win = self._make_window()
        self.assertIsNone(win._current_page_id)
        win.navigate("journal")
        self.assertEqual(win._current_page_id, "journal")
        self.assertIs(win.stack.currentWidget(), win.pages["journal"])
        self.assertTrue(win.nav_buttons["journal"].isChecked())
        self.assertEqual(win._nav_page_ids(), [value for kind, value in NAV if kind == "page"])
        self.assertEqual(len(win._nav_page_ids()), 15)

    def test_open_quick_nav_navigates_to_selected_page(self):
        win = self._make_window()
        win._current_page_id = "scanner"
        instances = []

        class FakeDialog:
            result_value = QDialog.Accepted
            selected_value = "network"

            def __init__(self, entries, parent=None, current_page=None):
                self.entries = list(entries)
                self.parent = parent
                self.current_page = current_page
                self.selected_page = None
                self.deleted = False
                instances.append(self)

            def exec(self):
                self.selected_page = self.selected_value
                return self.result_value

            def deleteLater(self):
                self.deleted = True

        visited = []
        win.navigate = lambda page_id: visited.append(page_id)
        with mock.patch.object(main_window_module, "QuickNavDialog", FakeDialog):
            win.open_quick_nav()
        self.assertEqual(len(instances), 1)
        dialog = instances[0]
        self.assertEqual([e.page_id for e in dialog.entries], [value for kind, value in NAV if kind == "page"])
        self.assertIs(dialog.parent, win)
        self.assertEqual(dialog.current_page, "scanner")
        self.assertTrue(dialog.deleted)
        self.assertEqual(visited, ["network"])
        self.assertFalse(win._quick_nav_open)

    def test_open_quick_nav_rejected_or_invalid_page_does_not_navigate(self):
        win = self._make_window()
        visited = []
        win.navigate = lambda page_id: visited.append(page_id)

        class FakeDialog:
            result_value = QDialog.Rejected
            selected_value = "network"

            def __init__(self, entries, parent=None, current_page=None):
                self.selected_page = None

            def exec(self):
                self.selected_page = self.selected_value
                return self.result_value

            def deleteLater(self):
                pass

        with mock.patch.object(main_window_module, "QuickNavDialog", FakeDialog):
            win.open_quick_nav()
            self.assertEqual(visited, [])
            self.assertFalse(win._quick_nav_open)

            FakeDialog.result_value = QDialog.Accepted
            FakeDialog.selected_value = "does-not-exist"
            win.open_quick_nav()
            self.assertEqual(visited, [])
            self.assertFalse(win._quick_nav_open)

            FakeDialog.selected_value = None
            win.open_quick_nav()
            self.assertEqual(visited, [])
            self.assertFalse(win._quick_nav_open)

    def test_open_quick_nav_is_not_reentrant(self):
        win = self._make_window()
        created = []

        class ReentrantDialog:
            def __init__(self, entries, parent=None, current_page=None):
                created.append(self)
                self.selected_page = None

            def exec(self):
                win.open_quick_nav()  # e.g. Ctrl+K pressed again while the dialog is open
                return QDialog.Rejected

            def deleteLater(self):
                pass

        with mock.patch.object(main_window_module, "QuickNavDialog", ReentrantDialog):
            win.open_quick_nav()
        self.assertEqual(len(created), 1)
        self.assertFalse(win._quick_nav_open)


if __name__ == "__main__":
    unittest.main()
