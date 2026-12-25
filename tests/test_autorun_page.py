"""Tests for the «Автозапуск» page: nested Run / RunOnce / Winlogon / … categories,
startup folders and the task scheduler, all sharing one autorun table view.

Run:
    .venv\\Scripts\\python.exe -m unittest tests.test_autorun_page -v
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
_SESSION_DATA = tempfile.mkdtemp(prefix="totalityx_autorun_page_tests_")
os.environ["TOTALITYX_DATA_DIR"] = _SESSION_DATA

from PySide6.QtCore import QPoint, Qt  # noqa: E402
from PySide6.QtGui import QPalette  # noqa: E402
from PySide6.QtWidgets import QApplication, QTableWidget  # noqa: E402

from totalityx.core import autorun, config, scheduler  # noqa: E402
from totalityx.ui.pages import autorun_page as autorun_page_module  # noqa: E402
from totalityx.ui.pages.autorun_page import (  # noqa: E402
    REG_HINT, REG_PLACEHOLDER, REG_TABS, STARTUP_HINT, STARTUP_PLACEHOLDER, TOP_TABS,
    AutorunListView, AutorunPage,
)
from totalityx.ui.widgets import (  # noqa: E402
    COLOR_ACCENT, COLOR_BAD, COLOR_MUTED, COLOR_OK, COLOR_WARN,
)

_APP = QApplication.instance() or QApplication([])


def tearDownModule():
    import logging

    root = logging.getLogger("totalityx")
    for handler in list(root.handlers):
        handler.close()
        root.removeHandler(handler)
    shutil.rmtree(_SESSION_DATA, ignore_errors=True)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

class FakeMain:
    def __init__(self, cfg: dict | None = None):
        self.config = dict(config.DEFAULTS) if cfg is None else dict(cfg)
        self.toasts: list[tuple[str, str]] = []

    def notify(self, text: str, tone: str = "ok"):
        self.toasts.append((text, tone))


RUN_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN32_PATH = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
RUNONCE_PATH = r"Software\Microsoft\Windows\CurrentVersion\RunOnce"
RUNONCE32_PATH = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"
POLICY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"

ALL_CATEGORIES = ["run", "runonce", "winlogon", "appinit", "policies", "startup"]
REG_INDEX = {key: index for index, (key, _label) in enumerate(REG_TABS)}


def make_item(**overrides) -> autorun.AutorunItem:
    base = dict(
        name="App",
        command='"C:\\Program Files\\Vendor\\app.exe"',
        location="HKCU\\...\\Run",
        kind="registry",
        executable="C:\\Program Files\\Vendor\\app.exe",
        exists=True,
        reg_path=RUN_PATH,
    )
    base.update(overrides)
    return autorun.AutorunItem(**base)


def risk_entry(item: autorun.AutorunItem, sev=None, reasons=None) -> dict:
    if sev is None and reasons is None:
        sev, reasons = autorun.autorun_risk(item)
    return {"item": item, "sev": sev, "reasons": list(reasons or [])}


def sample_items() -> list[autorun.AutorunItem]:
    startup_path = (r"C:\Users\User\AppData\Roaming\Microsoft\Windows\Start Menu"
                    r"\Programs\Startup\start.bat")
    return [
        make_item(name="Zed", command="powershell.exe -NoP -EncodedCommand SQBFAFgA",
                  executable="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                  location="HKCU\\...\\Run"),
        make_item(name="Alpha", command="C:\\Vendor\\gone.exe", executable="C:\\Vendor\\gone.exe",
                  exists=False, location="HKLM\\...\\Run (64-бит)"),
        make_item(name="Beta", location="HKCU\\...\\Run (32-бит)", reg_path=RUN32_PATH),
        make_item(name="Once", location="HKLM\\...\\RunOnce (64-бит)", reg_path=RUNONCE_PATH,
                  command='"C:\\Program Files\\Vendor\\once.exe"',
                  executable="C:\\Program Files\\Vendor\\once.exe"),
        make_item(name="Userinit", kind="winlogon", location="HKLM\\...\\Winlogon",
                  reg_path=autorun.WINLOGON_PATH, value_name="Userinit",
                  command="C:\\temp\\x.exe", executable="C:\\temp\\x.exe", is_default=False),
        make_item(name="AppInit_DLLs", kind="appinit", location="HKLM\\...\\AppInit_DLLs (64-бит)",
                  command="C:\\Windows\\System32\\foo.dll", executable=None, exists=None, reg_path=""),
        make_item(name="Pol", location="HKLM\\...\\Policies\\Explorer\\Run", policy=True,
                  reg_path=POLICY_PATH),
        make_item(name="start.bat", kind="startup", location="Папка автозагрузки (пользователь)",
                  command=startup_path, executable=startup_path, exists=True, file_path=startup_path,
                  reg_path=""),
    ]


def empty_groups() -> dict[str, list[autorun.AutorunItem]]:
    return {key: [] for key, _label in autorun.AUTORUN_CATEGORIES}


def groups_from_items(items: list[autorun.AutorunItem]) -> dict[str, list[autorun.AutorunItem]]:
    groups = empty_groups()
    for item in items:
        groups[item.category].append(item)
    return groups


def task_fixture(**overrides) -> dict:
    task = {
        "name": "UpdateCheck", "full_name": "\\Vendor\\UpdateCheck", "path": "\\Vendor",
        "state": "Ready", "state_ru": "Готова", "actions": "C:\\Vendor\\upd.exe",
        "triggers": "Каждый день", "author": "Vendor", "description": "Проверка обновлений",
    }
    task.update(overrides)
    return task


class FakeMenu:
    """Stand-in for QMenu that records actions without opening a modal menu."""

    instances: list["FakeMenu"] = []

    def __init__(self, parent=None):
        self.parent = parent
        self.actions: list[tuple[str, object]] = []
        self.exec_pos = None
        FakeMenu.instances.append(self)

    def addAction(self, text, callback=None):
        self.actions.append((text, callback))

    def addSeparator(self):
        self.actions.append(("---", None))

    def exec(self, pos):
        self.exec_pos = pos

    def texts(self) -> list[str]:
        return [text for text, _callback in self.actions]

    def trigger(self, text: str):
        for action_text, callback in self.actions:
            if action_text == text and callback is not None:
                callback()
                return
        raise AssertionError(f"menu action not found: {text}")


# ---------------------------------------------------------------------------
# Base class
# ---------------------------------------------------------------------------

class AutorunPageTestBase(unittest.TestCase):
    def setUp(self):
        old_style = _APP.styleSheet()
        old_palette = QPalette(_APP.palette())
        self.addCleanup(lambda: _APP.setStyleSheet(old_style))
        self.addCleanup(lambda: _APP.setPalette(old_palette))
        self.main = FakeMain()
        self.page = AutorunPage(self.main)
        self.addCleanup(self._dispose_page)

    def _dispose_page(self):
        self.page.shutdown(3000)
        self.page.deleteLater()
        QApplication.processEvents()

    @staticmethod
    def _pump_until(predicate, timeout: float = 5.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            QApplication.processEvents()
            if predicate():
                return True
            time.sleep(0.01)
        QApplication.processEvents()
        return bool(predicate())

    def column(self, col: int, view: AutorunListView | None = None) -> list[str]:
        table = (view or self.page.view).table
        return [table.item(r, col).text() for r in range(table.rowCount())]

    def visible_names(self, view: AutorunListView | None = None) -> list[str]:
        table = (view or self.page.view).table
        return [table.item(r, 1).text() for r in range(table.rowCount())
                if not table.isRowHidden(r)]

    def names(self) -> list[str]:
        return self.column(1)

    def visible(self) -> list[str]:
        return self.visible_names()

    def populate(self, items: list[autorun.AutorunItem] | None = None) -> list[dict]:
        entries = [risk_entry(item) for item in (sample_items() if items is None else items)]
        self.page._autoruns_done(entries)
        return entries

    def show_registry(self, key: str):
        self.page.tabs.setCurrentIndex(0)
        self.page.reg_tabs.setCurrentIndex(REG_INDEX[key])

    def show_startup(self):
        self.page.tabs.setCurrentIndex(1)

    def show_tasks(self, load: bool = True):
        if load:
            self.page.tabs.setCurrentIndex(2)
        else:
            with mock.patch.object(self.page, "_load_tasks"):
                self.page.tabs.setCurrentIndex(2)


# ---------------------------------------------------------------------------
# Structure
# ---------------------------------------------------------------------------

class AutorunPageStructureTests(AutorunPageTestBase):
    def test_top_and_registry_tabs_match_simple_unlocker_layout(self):
        self.assertEqual([self.page.tabs.tabText(i) for i in range(self.page.tabs.count())],
                         ["Реестр", "Папка автозагрузки", "Планировщик задач"])
        self.assertEqual([self.page.reg_tabs.tabText(i) for i in range(self.page.reg_tabs.count())],
                         ["Run", "RunOnce", "Winlogon", "AppInit_DLLs", "Политики"])
        self.assertEqual([label for _key, label in TOP_TABS],
                         ["Реестр", "Папка автозагрузки", "Планировщик задач"])
        self.assertEqual([key for key, _label in REG_TABS],
                         ["run", "runonce", "winlogon", "appinit", "policies"])
        self.assertEqual(self.page.tabs.currentIndex(), 0)
        self.assertEqual(self.page.reg_tabs.currentIndex(), 0)
        self.assertEqual(self.page._category, "run")
        self.assertEqual(self.page.reg_tabs.objectName(), "subTabs")
        self.assertFalse(self.page.tabs.expanding())
        self.assertFalse(self.page.reg_tabs.expanding())
        self.assertFalse(self.page.tabs.drawBase())
        self.assertFalse(self.page.reg_tabs.drawBase())

    def test_all_categories_share_a_single_autorun_table_view(self):
        view = self.page.view
        self.assertIsInstance(view, AutorunListView)
        self.assertIs(view.page, self.page)
        headers = [view.table.horizontalHeaderItem(i).text() for i in range(view.table.columnCount())]
        self.assertEqual(headers, ["Риск", "Название", "Команда", "Расположение", "Файл"])
        self.assertEqual(view.table.rowCount(), 0)
        # One autorun table (reused by every category) plus the task scheduler table — nothing more.
        tables = self.page.findChildren(QTableWidget)
        self.assertEqual(len(tables), 2)
        self.assertIn(view.table, tables)
        self.assertIn(self.page.task_table, tables)

    def test_view_toolbar_and_initial_buttons(self):
        view = self.page.view
        self.assertEqual(view.search.text(), "")
        self.assertEqual(view.search.placeholderText(), REG_PLACEHOLDER)
        self.assertEqual(view.risky_only.text(), "Только подозрительные")
        self.assertFalse(view.risky_only.isChecked())
        self.assertEqual(view.remove_btn.text(), "Удалить из автозапуска")
        self.assertEqual(view.open_btn.text(), "Открыть папку")
        self.assertEqual(view.props_btn.text(), "Свойства")
        self.assertEqual(view.refresh_btn.text(), "Обновить")
        self.assertEqual(view.status.text(), "")
        self.assertEqual(view.hint.text(), REG_HINT)
        self.assertTrue(view.refresh_btn.isEnabled())
        for button in (view.remove_btn, view.open_btn, view.props_btn):
            self.assertFalse(button.isEnabled())

    def test_compatibility_aliases_point_to_shared_view(self):
        view = self.page.view
        self.assertIs(self.page.table, view.table)
        self.assertIs(self.page.search, view.search)
        self.assertIs(self.page.risky_only, view.risky_only)
        self.assertIs(self.page.remove_btn, view.remove_btn)
        self.assertIs(self.page.open_btn, view.open_btn)
        self.assertIs(self.page.props_btn, view.props_btn)
        self.assertIs(self.page.refresh_btn, view.refresh_btn)
        self.assertIs(self.page.autorun_status, view.status)

    def test_panels_visibility_follows_top_tabs(self):
        self.assertFalse(self.page._autorun_panel.isHidden())
        self.assertTrue(self.page._tasks_panel.isHidden())
        self.assertFalse(self.page.reg_tabs.isHidden())

        self.show_tasks(load=False)
        self.assertTrue(self.page._autorun_panel.isHidden())
        self.assertFalse(self.page._tasks_panel.isHidden())

        self.show_startup()
        self.assertFalse(self.page._autorun_panel.isHidden())
        self.assertTrue(self.page._tasks_panel.isHidden())
        self.assertTrue(self.page.reg_tabs.isHidden())
        self.assertEqual(self.page._category, "startup")

        self.show_registry("run")
        self.assertFalse(self.page.reg_tabs.isHidden())
        self.assertEqual(self.page._category, "run")

    def test_switching_tabs_never_recreates_the_view(self):
        view = self.page.view
        for key in REG_INDEX:
            self.show_registry(key)
            self.assertIs(self.page.view, view)
            self.assertIs(self.page.table, view.table)
        self.show_startup()
        self.assertIs(self.page.view, view)
        self.show_tasks(load=False)
        self.show_registry("run")
        self.assertIs(self.page.view, view)

    def test_empty_categories_have_zero_status_per_tab(self):
        self.show_registry("runonce")
        self.assertEqual(self.page.view.status.text(), "Записей: 0 · подозрительных: 0")
        self.show_startup()
        self.assertEqual(self.page.view.hint.text(), STARTUP_HINT)
        self.assertEqual(self.page.view.search.placeholderText(), STARTUP_PLACEHOLDER)
        self.assertEqual(self.page.view.status.text(), "Записей: 0 · подозрительных: 0")
        self.show_registry("run")
        self.assertEqual(self.page.view.hint.text(), REG_HINT)
        self.assertEqual(self.page.view.search.placeholderText(), REG_PLACEHOLDER)


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

class AutorunPageRenderingTests(AutorunPageTestBase):
    def test_entries_are_split_by_category_without_duplicates(self):
        self.populate()
        expected = {
            "run": ["Zed", "Alpha", "Beta"],
            "runonce": ["Once"],
            "winlogon": ["Userinit"],
            "appinit": ["AppInit_DLLs"],
            "policies": ["Pol"],
            "startup": ["start.bat"],
        }
        self.assertEqual(list(self.page._by_category), ALL_CATEGORIES)
        for key, names in expected.items():
            self.assertEqual([e["item"].name for e in self.page._by_category[key]], names, key)
        counts = [len(self.page._by_category[key]) for key in ALL_CATEGORIES]
        self.assertEqual(counts, [3, 1, 1, 1, 1, 1])
        self.assertEqual(sum(counts), len(sample_items()))
        self.assertEqual(len(self.page._entries), len(sample_items()))

    def test_default_tab_renders_run_category_sorted_by_severity_then_location(self):
        self.populate()
        self.assertEqual(self.page._category, "run")
        self.assertEqual(self.names(), ["Zed", "Alpha", "Beta"])
        self.assertEqual(self.column(0), ["Высокий", "Средний", "—"])
        self.assertEqual(self.column(3), ["HKCU\\...\\Run", "HKLM\\...\\Run (64-бит)", "HKCU\\...\\Run (32-бит)"])
        self.assertEqual(self.column(4), ["Найден", "Не найден", "Найден"])
        self.assertEqual(self.page.view.status.text(), "Записей: 3 · подозрительных: 1")

    def test_each_registry_subtab_shows_only_its_own_category(self):
        self.populate()
        expected = {
            "run": (["Zed", "Alpha", "Beta"], "Записей: 3 · подозрительных: 1"),
            "runonce": (["Once"], "Записей: 1 · подозрительных: 0"),
            "winlogon": (["Userinit"], "Записей: 1 · подозрительных: 1"),
            "appinit": (["AppInit_DLLs"], "Записей: 1 · подозрительных: 1"),
            "policies": (["Pol"], "Записей: 1 · подозрительных: 0"),
        }
        for key, (names, status) in expected.items():
            self.show_registry(key)
            self.assertEqual(self.page._category, key)
            self.assertEqual(self.page.reg_tabs.currentIndex(), REG_INDEX[key])
            self.assertEqual(self.page.view.status.text(), status, key)
            self.assertEqual(self.names(), names, key)
            self.assertEqual(len(self.page._entries), len(sample_items()), key)

    def test_startup_tab_shows_startup_folder_entries(self):
        self.populate()
        self.show_startup()
        self.assertEqual(self.page._category, "startup")
        self.assertEqual(self.names(), ["start.bat"])
        self.assertEqual(self.column(3), ["Папка автозагрузки (пользователь)"])
        self.assertEqual(self.page.view.status.text(), "Записей: 1 · подозрительных: 1")
        self.assertEqual(self.page.view.hint.text(), STARTUP_HINT)
        self.assertIn("карантин", self.page.view.hint.text())
        self.assertEqual(self.page.view.search.placeholderText(), STARTUP_PLACEHOLDER)
        self.assertTrue(self.page.reg_tabs.isHidden())

    def test_registry_hint_and_subtabs_are_restored_after_startup(self):
        self.populate()
        self.show_registry("runonce")
        self.assertEqual(self.names(), ["Once"])
        self.show_startup()
        self.assertEqual(self.names(), ["start.bat"])
        self.show_registry("runonce")
        self.assertFalse(self.page.reg_tabs.isHidden())
        self.assertEqual(self.page.reg_tabs.currentIndex(), REG_INDEX["runonce"])
        self.assertEqual(self.page._category, "runonce")
        self.assertEqual(self.names(), ["Once"])
        self.assertEqual(self.page.view.hint.text(), REG_HINT)
        self.assertEqual(self.page.view.search.placeholderText(), REG_PLACEHOLDER)

    def test_changing_registry_subtab_while_on_startup_tab_is_deferred(self):
        self.populate()
        self.show_startup()
        # The hidden sub-tab bar changes index, but the visible startup list must stay put.
        self.page.reg_tabs.setCurrentIndex(REG_INDEX["appinit"])
        self.assertEqual(self.page._category, "startup")
        self.assertEqual(self.names(), ["start.bat"])
        self.show_registry("appinit")  # opens the «Реестр» top tab on the stored AppInit_DLLs sub-tab
        self.assertEqual(self.page._category, "appinit")
        self.assertEqual(self.names(), ["AppInit_DLLs"])

    def test_32bit_run_and_runonce_entries_share_their_tabs(self):
        items = [
            make_item(name="Run64", location="HKLM\\...\\Run (64-бит)"),
            make_item(name="Run32", location="HKCU\\...\\Run (32-бит)", reg_path=RUN32_PATH),
            make_item(name="Once64", location="HKLM\\...\\RunOnce (64-бит)", reg_path=RUNONCE_PATH),
            make_item(name="Once32", location="HKCU\\...\\RunOnce (32-бит)", reg_path=RUNONCE32_PATH),
        ]
        self.populate(items)
        # Clean entries are sorted by location: HKCU (32-bit) before HKLM (64-bit).
        self.show_registry("run")
        self.assertEqual(self.names(), ["Run32", "Run64"])
        self.assertEqual(self.column(3), ["HKCU\\...\\Run (32-бит)", "HKLM\\...\\Run (64-бит)"])
        self.show_registry("runonce")
        self.assertEqual(self.names(), ["Once32", "Once64"])
        self.assertEqual(self.column(3), ["HKCU\\...\\RunOnce (32-бит)", "HKLM\\...\\RunOnce (64-бит)"])

    def test_rows_show_risk_reasons_and_colors(self):
        self.populate()
        table = self.page.view.table
        high = table.item(0, 0)
        self.assertEqual(high.text(), "Высокий")
        self.assertEqual(high.foreground().color().name().lower(), COLOR_BAD)
        self.assertTrue(high.font().bold())
        self.assertIn("PowerShell", high.toolTip())
        self.assertIsInstance(high.data(Qt.UserRole), dict)
        self.assertEqual(high.data(Qt.UserRole)["sev"], "high")
        self.assertIs(high.data(Qt.UserRole)["item"], self.page._entries[0]["item"])

        self.assertEqual(table.item(0, 1).text(), "Zed")
        self.assertTrue(table.item(0, 1).font().bold())
        self.assertEqual(table.item(0, 2).text(), "powershell.exe -NoP -EncodedCommand SQBFAFgA")
        self.assertEqual(table.item(0, 4).foreground().color().name().lower(), COLOR_OK)

        medium = table.item(1, 0)
        self.assertEqual(medium.text(), "Средний")
        self.assertEqual(medium.foreground().color().name().lower(), COLOR_WARN)
        self.assertTrue(medium.font().bold())
        self.assertIn("не найден", medium.toolTip().lower())
        self.assertEqual(table.item(1, 4).text(), "Не найден")
        self.assertEqual(table.item(1, 4).foreground().color().name().lower(), COLOR_WARN)

        clean = table.item(2, 0)
        self.assertEqual(clean.text(), "—")
        self.assertEqual(clean.foreground().color().name().lower(), COLOR_MUTED)
        self.assertEqual(clean.toolTip(), "")
        self.assertFalse(clean.font().bold())
        self.assertEqual(table.item(2, 4).text(), "Найден")

        self.show_registry("policies")
        pol = self.page.view.table.item(0, 0)
        self.assertEqual(pol.text(), "Средний")
        self.assertIn("политики", pol.toolTip().lower())
        self.assertEqual(self.page.view.table.item(0, 4).text(), "Найден")

        self.show_registry("winlogon")
        wl = self.page.view.table.item(0, 0)
        self.assertEqual(wl.text(), "Высокий")
        self.assertIn("Winlogon", wl.toolTip())

        self.show_registry("appinit")
        ai = self.page.view.table
        self.assertEqual(ai.item(0, 4).text(), "—")
        self.assertEqual(ai.item(0, 4).foreground().color().name().lower(), COLOR_MUTED)

        self.show_startup()
        startup = self.page.view.table
        self.assertEqual(startup.item(0, 0).text(), "Высокий")
        self.assertEqual(startup.item(0, 0).foreground().color().name().lower(), COLOR_BAD)
        self.assertIn("сценарий", startup.item(0, 0).toolTip().lower())
        self.assertEqual(startup.item(0, 3).text(), "Папка автозагрузки (пользователь)")

    def test_empty_scan_resets_every_category(self):
        self.populate()
        self.show_startup()
        self.page._autoruns_done([])
        self.assertEqual(self.page._entries, [])
        for key in ALL_CATEGORIES:
            self.assertEqual(self.page._by_category[key], [], key)
        self.assertEqual(self.page.view.table.rowCount(), 0)
        self.assertEqual(self.page.view.status.text(), "Записей: 0 · подозрительных: 0")
        self.assertIsNone(self.page.view.selected_entry())
        for key in REG_INDEX:
            self.show_registry(key)
            self.assertEqual(self.page.view.table.rowCount(), 0, key)
            self.assertEqual(self.page.view.status.text(), "Записей: 0 · подозрительных: 0", key)

    def test_entries_without_explicit_category_key_fall_back_to_item_category(self):
        entries = [risk_entry(item) for item in sample_items()]
        for entry in entries:
            self.assertNotIn("category", entry)
        self.page._autoruns_done(entries)
        self.assertEqual([e["item"].name for e in self.page._by_category["runonce"]], ["Once"])
        self.assertEqual([e["item"].name for e in self.page._by_category["policies"]], ["Pol"])
        self.assertEqual([e["item"].name for e in self.page._by_category["startup"]], ["start.bat"])
        self.show_startup()
        self.assertEqual(self.names(), ["start.bat"])


# ---------------------------------------------------------------------------
# Filtering and per-category state
# ---------------------------------------------------------------------------

class AutorunPageFilteringTests(AutorunPageTestBase):
    def setUp(self):
        super().setUp()
        self.populate()

    def test_search_filters_only_the_active_category_and_is_remembered(self):
        self.page.view.search.setText("gone")
        self.assertEqual(self.visible(), ["Alpha"])

        self.show_registry("runonce")
        self.assertEqual(self.page.view.search.text(), "")
        self.assertEqual(self.visible(), ["Once"])

        self.show_registry("run")
        self.assertEqual(self.page.view.search.text(), "gone")
        self.assertEqual(self.visible(), ["Alpha"])
        self.page.view.search.setText("powershell")
        self.assertEqual(self.visible(), ["Zed"])
        self.page.view.search.setText("64-бит")
        self.assertEqual(self.visible(), ["Alpha"])
        self.page.view.search.setText("нет такого")
        self.assertEqual(self.visible(), [])
        self.page.view.search.setText("")
        self.assertEqual(self.visible(), ["Zed", "Alpha", "Beta"])

    def test_search_is_remembered_across_startup_tab(self):
        self.page.view.search.setText("gone")
        self.assertEqual(self.visible(), ["Alpha"])
        self.show_startup()
        self.assertEqual(self.page.view.search.text(), "")
        self.assertEqual(self.visible(), ["start.bat"])
        self.page.view.search.setText("start")
        self.show_registry("run")
        self.assertEqual(self.page.view.search.text(), "gone")
        self.assertEqual(self.visible(), ["Alpha"])
        self.show_startup()
        self.assertEqual(self.page.view.search.text(), "start")
        self.assertEqual(self.visible(), ["start.bat"])

    def test_search_matches_startup_file_name_and_location(self):
        self.show_startup()
        self.page.view.search.setText("start.bat")
        self.assertEqual(self.visible(), ["start.bat"])
        self.page.view.search.setText("пользователь")
        self.assertEqual(self.visible(), ["start.bat"])
        self.page.view.search.setText("общая")
        self.assertEqual(self.visible(), [])

    def test_risky_only_is_remembered_per_category(self):
        self.page.view.risky_only.setChecked(True)
        self.assertEqual(self.visible(), ["Zed", "Alpha"])

        self.show_registry("runonce")
        self.assertFalse(self.page.view.risky_only.isChecked())
        self.assertEqual(self.visible(), ["Once"])
        self.page.view.risky_only.setChecked(True)
        self.assertEqual(self.visible(), [])

        self.show_registry("run")
        self.assertTrue(self.page.view.risky_only.isChecked())
        self.assertEqual(self.visible(), ["Zed", "Alpha"])
        self.page.view.risky_only.setChecked(False)
        self.assertEqual(self.visible(), ["Zed", "Alpha", "Beta"])
        # Status counts always describe the whole category, not the filtered rows.
        self.assertEqual(self.page.view.status.text(), "Записей: 3 · подозрительных: 1")

    def test_search_and_risky_only_combine(self):
        self.page.view.risky_only.setChecked(True)
        self.page.view.search.setText("gone")
        self.assertEqual(self.visible(), ["Alpha"])
        self.page.view.search.setText("beta")
        self.assertEqual(self.visible(), [])

    def test_risky_only_treats_medium_risk_policies_as_suspicious(self):
        self.show_registry("policies")
        self.page.view.risky_only.setChecked(True)
        self.assertEqual(self.visible(), ["Pol"])
        self.assertIn("политики", self.page.view.table.item(0, 0).toolTip().lower())

    def test_reload_keeps_filters_of_current_category(self):
        self.show_registry("winlogon")
        self.page.view.search.setText("userinit")
        self.page.view.risky_only.setChecked(True)
        self.assertEqual(self.visible(), ["Userinit"])
        self.page._autoruns_done([risk_entry(item) for item in reversed(sample_items())])
        self.assertEqual(self.page._category, "winlogon")
        self.assertEqual(self.page.view.search.text(), "userinit")
        self.assertTrue(self.page.view.risky_only.isChecked())
        self.assertEqual(self.visible(), ["Userinit"])
        self.assertEqual(self.page.view.status.text(), "Записей: 1 · подозрительных: 1")


# ---------------------------------------------------------------------------
# Selection and actions
# ---------------------------------------------------------------------------

class AutorunPageSelectionAndActionsTests(AutorunPageTestBase):
    def setUp(self):
        super().setUp()
        self.items = sample_items()
        self.populate(self.items)

    def test_selection_enables_buttons_in_shared_view(self):
        view = self.page.view
        self.assertFalse(view.remove_btn.isEnabled())
        # Zed (row 0): high risk, executable exists -> all three actions available.
        view.table.selectRow(0)
        for button in (view.remove_btn, view.open_btn, view.props_btn):
            self.assertTrue(button.isEnabled())
        # Alpha (row 1): executable is missing -> properties disabled, removal/opening still allowed.
        view.table.selectRow(1)
        self.assertTrue(view.remove_btn.isEnabled())
        self.assertTrue(view.open_btn.isEnabled())
        self.assertFalse(view.props_btn.isEnabled())
        # Beta (row 2): clean, executable exists -> all available again.
        view.table.selectRow(2)
        self.assertTrue(view.props_btn.isEnabled())
        self.assertEqual(view.selected_entry()["item"].name, "Beta")
        # No selection at all.
        view.table.clearSelection()
        self.assertIsNone(view.selected_entry())
        for button in (view.remove_btn, view.open_btn, view.props_btn):
            self.assertFalse(button.isEnabled())

    def test_loading_disables_action_buttons(self):
        view = self.page.view
        view.table.selectRow(0)
        self.assertTrue(view.remove_btn.isEnabled())
        self.page._loading = True
        self.page._update_autorun_buttons()
        for button in (view.remove_btn, view.open_btn, view.props_btn):
            self.assertFalse(button.isEnabled())
        self.page._loading = False
        self.page._update_autorun_buttons()
        for button in (view.remove_btn, view.open_btn, view.props_btn):
            self.assertTrue(button.isEnabled())

    def test_selection_is_remembered_per_category(self):
        view = self.page.view
        view.table.selectRow(0)  # Zed
        self.assertEqual(view.selected_entry()["item"].name, "Zed")

        self.show_registry("runonce")
        self.assertIsNone(view.selected_entry())
        self.assertFalse(view.remove_btn.isEnabled())
        view.table.selectRow(0)  # Once
        self.assertEqual(view.selected_entry()["item"].name, "Once")

        self.show_registry("run")
        selected = view.selected_entry()
        self.assertIsNotNone(selected)
        self.assertEqual(selected["item"].name, "Zed")
        self.assertEqual(view.table.currentRow(), 0)
        self.assertTrue(view.remove_btn.isEnabled())

        self.show_registry("runonce")
        self.assertEqual(view.selected_entry()["item"].name, "Once")
        self.assertTrue(view.remove_btn.isEnabled())

    def test_selection_survives_switching_to_tasks_and_back(self):
        view = self.page.view
        view.table.selectRow(2)  # Beta
        self.assertEqual(view.selected_entry()["item"].name, "Beta")
        self.show_tasks(load=False)
        self.assertTrue(self.page._autorun_panel.isHidden())
        self.show_registry("run")
        self.assertFalse(self.page._autorun_panel.isHidden())
        selected = view.selected_entry()
        self.assertIsNotNone(selected)
        self.assertEqual(selected["item"].name, "Beta")
        self.assertTrue(view.remove_btn.isEnabled())

    def test_selection_is_kept_when_entries_are_rerendered(self):
        view = self.page.view
        view.table.selectRow(0)  # Zed
        self.assertEqual(view.selected_entry()["item"].name, "Zed")
        # Reload in a different order; selection must follow the same entry (location, name, command).
        entries = [risk_entry(item) for item in reversed(self.items)]
        self.page._autoruns_done(entries)
        self.assertEqual(self.names(), ["Zed", "Alpha", "Beta"])
        selected = view.selected_entry()
        self.assertIsNotNone(selected)
        self.assertEqual(selected["item"].name, "Zed")
        self.assertEqual(view.table.currentRow(), 0)
        self.assertTrue(view.remove_btn.isEnabled())

    def test_selection_disappears_with_entry_after_reload(self):
        view = self.page.view
        view.table.selectRow(1)  # Alpha
        remaining = [item for item in self.items if item.name != "Alpha"]
        self.page._autoruns_done([risk_entry(item) for item in remaining])
        self.assertEqual(self.names(), ["Zed", "Beta"])
        self.assertIsNone(view.selected_entry())
        self.assertFalse(view.remove_btn.isEnabled())

    def test_open_location_and_properties_use_selected_entry(self):
        view = self.page.view
        self.show_startup()
        view.table.selectRow(0)
        startup_item = view.selected_entry()["item"]
        with mock.patch.object(autorun_page_module.winapi, "open_file_location") as open_loc, \
                mock.patch.object(autorun_page_module.winapi, "show_file_properties") as props:
            view.open_btn.click()
            view.props_btn.click()
        open_loc.assert_called_once_with(startup_item.file_path)
        props.assert_called_once_with(startup_item.executable)

        # Registry entry with an existing executable opens/properties that executable.
        self.show_registry("run")
        view.table.selectRow(2)  # Beta
        beta = view.selected_entry()["item"]
        with mock.patch.object(autorun_page_module.winapi, "open_file_location") as open_loc, \
                mock.patch.object(autorun_page_module.winapi, "show_file_properties") as props:
            view.open_btn.click()
            view.props_btn.click()
        open_loc.assert_called_once_with(beta.executable)
        props.assert_called_once_with(beta.executable)

        # Missing executable: no Explorer call, an info box is shown instead.
        view.table.selectRow(1)  # Alpha
        alpha = view.selected_entry()["item"]
        with mock.patch.object(autorun_page_module.winapi, "open_file_location") as open_loc, \
                mock.patch.object(autorun_page_module.winapi, "show_file_properties") as props, \
                mock.patch.object(autorun_page_module, "info") as info_box:
            view.open_btn.click()
            self.page._show_properties()
        open_loc.assert_not_called()
        props.assert_not_called()
        self.assertEqual(info_box.call_count, 2)
        self.assertIn(alpha.name, info_box.call_args_list[0].args[2])
        self.assertIn(alpha.command, info_box.call_args_list[0].args[3])

    def test_remove_from_startup_uses_selected_entry_and_reloads(self):
        view = self.page.view
        self.show_startup()
        view.table.selectRow(0)
        startup_item = view.selected_entry()["item"]
        with mock.patch.object(autorun_page_module, "confirm", return_value=True) as confirm_box, \
                mock.patch.object(autorun_page_module.autorun, "remove_autorun",
                                  return_value=(True, "Удалено")) as remove_mock, \
                mock.patch.object(self.page, "run") as run_mock:
            view.remove_btn.click()
            self.assertEqual(confirm_box.call_args.args[1], "Удаление из автозапуска")
            self.assertIn("start.bat", confirm_box.call_args.args[2])
            self.assertEqual(confirm_box.call_args.kwargs.get("danger"), True)
            detail = confirm_box.call_args.kwargs.get("detail", "")
            self.assertIn("Причины:", detail)
            self.assertIn("сценарий", detail.lower())
            self.assertIn("карантин totalityX", detail)
            run_mock.assert_called_once()
            fn = run_mock.call_args.args[0]
            self.assertEqual(fn(), (True, "Удалено"))
            remove_mock.assert_called_once_with(startup_item)
        on_done = run_mock.call_args.kwargs["on_done"]
        on_finished = run_mock.call_args.kwargs["on_finished"]
        on_done((True, "Удалено"))
        self.assertEqual(self.main.toasts[-1], ("Удалено", "ok"))
        self.assertTrue(self.page._pending_autorun_reload)
        with mock.patch.object(self.page, "_load_autoruns") as reload_mock:
            on_finished()
        reload_mock.assert_called_once_with()
        self.assertFalse(self.page._pending_autorun_reload)

    def test_remove_from_registry_subtab_uses_that_selection(self):
        view = self.page.view
        self.show_registry("runonce")
        view.table.selectRow(0)
        once_item = view.selected_entry()["item"]
        with mock.patch.object(autorun_page_module, "confirm", return_value=True) as confirm_box, \
                mock.patch.object(autorun_page_module.autorun, "remove_autorun",
                                  return_value=(True, "Удалено")) as remove_mock, \
                mock.patch.object(self.page, "run") as run_mock:
            view.remove_btn.click()
            self.assertIn("Once", confirm_box.call_args.args[2])
            detail = confirm_box.call_args.kwargs.get("detail", "")
            self.assertNotIn("карантин", detail)
            self.assertNotIn("Причины:", detail)
            fn = run_mock.call_args.args[0]
            self.assertEqual(fn(), (True, "Удалено"))
            remove_mock.assert_called_once_with(once_item)

    def test_remove_cancelled_does_not_start_worker(self):
        view = self.page.view
        view.table.selectRow(0)
        with mock.patch.object(autorun_page_module, "confirm", return_value=False), \
                mock.patch.object(self.page, "run") as run_mock, \
                mock.patch.object(autorun_page_module.autorun, "remove_autorun") as remove_mock:
            view.remove_btn.click()
        run_mock.assert_not_called()
        remove_mock.assert_not_called()
        self.assertEqual(self.main.toasts, [])

    def test_remove_detail_lists_risk_reasons(self):
        view = self.page.view
        view.table.selectRow(0)  # Zed, high risk
        with mock.patch.object(autorun_page_module, "confirm", return_value=False) as confirm_box, \
                mock.patch.object(self.page, "run") as run_mock:
            view.remove_btn.click()
        detail = confirm_box.call_args.kwargs.get("detail", "")
        self.assertIn("powershell.exe", detail)
        self.assertIn("Причины:", detail)
        self.assertIn("PowerShell", detail)
        run_mock.assert_not_called()

    def test_remove_failure_shows_error_toast(self):
        view = self.page.view
        view.table.selectRow(0)
        with mock.patch.object(autorun_page_module, "confirm", return_value=True), \
                mock.patch.object(self.page, "run") as run_mock:
            view.remove_btn.click()
        on_done = run_mock.call_args.kwargs["on_done"]
        on_done((False, "Отказано в доступе"))
        self.assertEqual(self.main.toasts[-1], ("Не удалось: Отказано в доступе", "bad"))
        self.assertTrue(self.page._pending_autorun_reload)

    def test_context_menu_actions_follow_selected_entry(self):
        view = self.page.view
        FakeMenu.instances.clear()
        view.table.selectRow(0)  # Zed, executable exists
        with mock.patch.object(autorun_page_module, "QMenu", FakeMenu):
            self.page._autorun_menu(QPoint(5, 6))
        menu = FakeMenu.instances[-1]
        self.assertEqual(menu.texts(), ["Удалить из автозапуска", "Открыть папку", "Свойства файла", "---",
                                        "Копировать команду", "Копировать расположение"])
        self.assertIsInstance(menu.exec_pos, QPoint)

        view.table.selectRow(1)  # Alpha, executable missing -> no properties action
        with mock.patch.object(autorun_page_module, "QMenu", FakeMenu):
            self.page._autorun_menu(QPoint(1, 2))
        self.assertNotIn("Свойства файла", FakeMenu.instances[-1].texts())

        view.table.selectRow(2)  # Beta
        beta = view.selected_entry()["item"]
        with mock.patch.object(autorun_page_module, "QMenu", FakeMenu):
            self.page._autorun_menu(QPoint(1, 2))
        menu = FakeMenu.instances[-1]
        menu.trigger("Копировать команду")
        self.assertEqual(QApplication.clipboard().text(), beta.command)
        self.assertEqual(self.main.toasts[-1][0], "Скопировано в буфер обмена")
        menu.trigger("Копировать расположение")
        self.assertEqual(QApplication.clipboard().text(), beta.location)


# ---------------------------------------------------------------------------
# Background loading and tab lifecycle
# ---------------------------------------------------------------------------

class AutorunPageLoadingTests(AutorunPageTestBase):
    def test_load_autoruns_runs_worker_and_fills_every_category(self):
        items = sample_items()
        groups = groups_from_items(items)
        with mock.patch.object(autorun, "get_autoruns_by_category", return_value=groups) as getter:
            self.page._load_autoruns()
            self.assertTrue(self.page._loading)
            self.assertTrue(self.page._autoruns_scanning)
            self.assertFalse(self.page.refresh_btn.isEnabled())
            self.assertEqual(self.page.view.status.text(), "Сканирование…")
            self.assertFalse(self.page.remove_btn.isEnabled())
            self.assertTrue(self._pump_until(lambda: not self.page._loading),
                            "фоновое сканирование автозапуска не завершилось")
            QApplication.processEvents()
        getter.assert_called_once_with()
        self.assertEqual(list(getattr(self.page, "_tx_workers", [])), [])
        self.assertFalse(self.page._loading)
        self.assertFalse(self.page._autoruns_scanning)
        self.assertTrue(self.page.refresh_btn.isEnabled())
        self.assertEqual(self.names(), ["Zed", "Alpha", "Beta"])
        self.assertEqual(self.page.view.status.text(), "Записей: 3 · подозрительных: 1")
        # Every other category is already filled and switching tabs performs no second scan.
        self.show_registry("runonce")
        self.assertEqual(self.names(), ["Once"])
        self.show_registry("winlogon")
        self.assertEqual(self.names(), ["Userinit"])
        self.show_registry("appinit")
        self.assertEqual(self.names(), ["AppInit_DLLs"])
        self.show_registry("policies")
        self.assertEqual(self.names(), ["Pol"])
        self.show_startup()
        self.assertEqual(self.names(), ["start.bat"])
        self.assertNotIn("Сканирование", self.page.view.status.text())
        self.assertEqual(getter.call_count, 1)

    def test_switching_category_while_scanning_keeps_scanning_status(self):
        started: list[bool] = []
        release: list[bool] = []

        def slow_groups():
            started.append(True)
            deadline = time.monotonic() + 3.0
            while not release and time.monotonic() < deadline:
                time.sleep(0.01)
            return groups_from_items(sample_items())

        with mock.patch.object(autorun, "get_autoruns_by_category", side_effect=slow_groups) as getter:
            self.page._load_autoruns()
            self.assertTrue(self._pump_until(lambda: bool(started)))
            self.show_startup()
            self.assertEqual(self.page._category, "startup")
            self.assertEqual(self.page.view.hint.text(), STARTUP_HINT)
            self.assertEqual(self.page.view.status.text(), "Сканирование…")
            self.page.tabs.setCurrentIndex(0)
            self.show_registry("policies")
            self.assertEqual(self.page.view.status.text(), "Сканирование…")
            release.append(True)
            self.assertTrue(self._pump_until(lambda: not self.page._loading),
                            "фоновое сканирование автозапуска не завершилось")
            QApplication.processEvents()
            self.assertEqual(getter.call_count, 1)
        self.assertEqual(self.page._category, "policies")
        self.assertEqual(self.names(), ["Pol"])
        self.assertEqual(self.page.view.status.text(), "Записей: 1 · подозрительных: 0")

    def test_load_error_is_shown_and_buttons_restored(self):
        with mock.patch.object(autorun, "get_autoruns_by_category", side_effect=RuntimeError("boom")):
            self.page._load_autoruns()
            self.assertTrue(self._pump_until(lambda: not self.page._loading),
                            "фоновое сканирование автозапуска не завершилось")
            QApplication.processEvents()
        self.assertFalse(self.page._autoruns_scanning)
        self.assertEqual(self.page.view.status.text(), "Ошибка: boom")
        self.assertTrue(self.page.refresh_btn.isEnabled())
        self.assertEqual(self.main.toasts[-1], ("Не удалось прочитать автозапуск: boom", "bad"))

    def test_second_load_while_loading_is_ignored(self):
        started = []
        release = []

        def slow_groups():
            started.append(True)
            deadline = time.monotonic() + 3.0
            while not release and time.monotonic() < deadline:
                time.sleep(0.01)
            return empty_groups()

        with mock.patch.object(autorun, "get_autoruns_by_category", side_effect=slow_groups) as getter:
            self.page._load_autoruns()
            self.assertTrue(self._pump_until(lambda: bool(started)))
            self.page._load_autoruns()  # refresh button click while a scan is in progress
            self.assertEqual(getter.call_count, 1)
            release.append(True)
            self.assertTrue(self._pump_until(lambda: not self.page._loading))
            QApplication.processEvents()
        self.assertEqual(getter.call_count, 1)
        self.assertEqual(self.page.view.status.text(), "Записей: 0 · подозрительных: 0")

    def test_on_show_loads_autoruns_once_and_tasks_lazily(self):
        with mock.patch.object(autorun, "get_autoruns_by_category", return_value=empty_groups()) as getter, \
                mock.patch.object(scheduler, "list_tasks", return_value=[task_fixture()]) as list_tasks:
            self.page.on_show()
            self.assertTrue(self._pump_until(lambda: not self.page._loading))
            QApplication.processEvents()
            self.assertEqual(getter.call_count, 1)
            self.assertEqual(list_tasks.call_count, 0)
            self.assertFalse(self.page._tasks_loaded)

            # Top-level tabs: 0 — registry, 1 — startup folders, 2 — scheduled tasks.
            self.page.tabs.setCurrentIndex(2)
            self.assertTrue(self._pump_until(
                lambda: self.page._tasks_loaded and not self.page._loading and self.page.task_table.rowCount() == 1
            ), "задачи планировщика не загрузились")
            QApplication.processEvents()
            self.assertEqual(list_tasks.call_count, 1)
            self.assertEqual(self.page.task_status.text(), "Задач: 1")
            self.assertEqual(self.page.task_table.item(0, 1).text(), "UpdateCheck")
            # Ready tasks use the accent colour.
            self.assertEqual(self.page.task_table.item(0, 0).foreground().color().name().lower(), COLOR_ACCENT)

            # Task actions are enabled only when the tasks tab is active and a task is selected.
            self.assertFalse(self.page.task_run_btn.isEnabled())
            self.page.task_table.selectRow(0)
            for button in (self.page.task_run_btn, self.page.task_stop_btn, self.page.task_enable_btn,
                           self.page.task_disable_btn, self.page.task_delete_btn):
                self.assertTrue(button.isEnabled())
            self.show_registry("run")
            for button in (self.page.task_run_btn, self.page.task_stop_btn, self.page.task_enable_btn,
                           self.page.task_disable_btn, self.page.task_delete_btn):
                self.assertFalse(button.isEnabled())
            self.page.tabs.setCurrentIndex(2)
            self.assertTrue(self.page.task_run_btn.isEnabled())
            self.assertEqual(list_tasks.call_count, 1)  # already loaded, no second scan

            # Inner registry tabs switch the shared view without any loading.
            self.page.tabs.setCurrentIndex(0)
            self.page.reg_tabs.setCurrentIndex(REG_INDEX["appinit"])
            self.assertEqual(self.page._category, "appinit")
            self.page.on_show()
            self.assertEqual(getter.call_count, 1)

    def test_startup_tab_then_registry_tab_does_not_trigger_any_loading(self):
        with mock.patch.object(autorun, "get_autoruns_by_category", return_value=empty_groups()) as getter, \
                mock.patch.object(scheduler, "list_tasks", return_value=[]) as list_tasks:
            self.page.on_show()
            self.assertTrue(self._pump_until(lambda: not self.page._loading))
            QApplication.processEvents()
            self.show_startup()
            self.assertEqual(self.page._category, "startup")
            self.show_registry("runonce")
            self.assertEqual(self.page._category, "runonce")
            QApplication.processEvents()
        self.assertEqual(getter.call_count, 1)
        self.assertEqual(list_tasks.call_count, 0)

    def test_tasks_requested_while_autoruns_are_loading_start_after_finish(self):
        started: list[bool] = []
        release: list[bool] = []

        def slow_groups():
            started.append(True)
            deadline = time.monotonic() + 3.0
            while not release and time.monotonic() < deadline:
                time.sleep(0.01)
            return empty_groups()

        with mock.patch.object(autorun, "get_autoruns_by_category", side_effect=slow_groups), \
                mock.patch.object(scheduler, "list_tasks", return_value=[task_fixture()]) as list_tasks:
            self.page.on_show()
            self.assertTrue(self._pump_until(lambda: bool(started)))
            # User switches to the tasks tab while the autorun scan is still running.
            self.show_tasks()
            self.assertEqual(list_tasks.call_count, 0)
            self.assertFalse(self.page._tasks_loaded)
            self.assertTrue(self.page._autorun_panel.isHidden())
            release.append(True)
            self.assertTrue(self._pump_until(
                lambda: self.page._tasks_loaded and not self.page._loading
            ), "задачи не загрузились после завершения сканирования автозапуска")
            QApplication.processEvents()
        self.assertEqual(list_tasks.call_count, 1)
        self.assertEqual(self.page.task_table.rowCount(), 1)
        self.assertEqual(self.page._category, "run")

    def test_pending_autorun_reload_is_not_replaced_by_tasks_load(self):
        # If a removal scheduled a reload, _autoruns_finish restarts the scan first and only then tasks load.
        with mock.patch.object(self.page, "_load_autoruns") as reload_mock, \
                mock.patch.object(self.page, "_load_tasks") as tasks_mock:
            self.page.tabs.blockSignals(True)
            self.page.tabs.setCurrentIndex(2)
            self.page.tabs.blockSignals(False)
            self.page._tasks_loaded = False
            self.page._pending_autorun_reload = True
            self.page._autoruns_finish()
        reload_mock.assert_called_once_with()
        tasks_mock.assert_not_called()
        self.assertFalse(self.page._pending_autorun_reload)
        # Once the restarted scan finishes with no pending reload left, the tasks tab loads its data.
        with mock.patch.object(self.page, "_load_autoruns") as reload_mock, \
                mock.patch.object(self.page, "_load_tasks") as tasks_mock:
            self.page._autoruns_finish()
        reload_mock.assert_not_called()
        tasks_mock.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
