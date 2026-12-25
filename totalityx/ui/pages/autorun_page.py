"""Autorun page: registry categories (Run, RunOnce, Winlogon, AppInit_DLLs, policies),
startup folders and scheduled tasks."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QHBoxLayout, QLabel, QMenu, QTabBar, QVBoxLayout, QWidget,
)

from ...core import autorun, scheduler, winapi
from ..widgets import (
    COLOR_ACCENT, COLOR_BAD, COLOR_MUTED, COLOR_OK, COLOR_WARN, PageHeader, cell, confirm,
    filter_table, info, make_button, make_table, search_box, selected_data, set_rows, table_card,
)
from .base import BasePage

SEV_RU = {"high": "Высокий", "medium": "Средний"}
SEV_COLOR = {"high": COLOR_BAD, "medium": COLOR_WARN}
SEV_RANK = {"high": 0, "medium": 1, None: 2}

# Top-level tabs: registry categories, startup folders and the task scheduler.
TOP_TABS: list[tuple[str, str]] = [
    ("registry", "Реестр"),
    ("startup", "Папка автозагрузки"),
    ("tasks", "Планировщик задач"),
]
# Sub-tabs inside the «Реестр» tab, in display order.
REG_TABS: list[tuple[str, str]] = [
    ("run", "Run"),
    ("runonce", "RunOnce"),
    ("winlogon", "Winlogon"),
    ("appinit", "AppInit_DLLs"),
    ("policies", "Политики"),
]
REG_HINT = "Удаление записи из реестра необратимо. Будьте осторожны с системными записями."
STARTUP_HINT = "Файлы из папок автозагрузки при удалении перемещаются в карантин, а не стираются безвозвратно."
REG_PLACEHOLDER = "Поиск по названию, команде, расположению…"
STARTUP_PLACEHOLDER = "Поиск по имени файла, пути, расположению…"


class AutorunListView(QWidget):
    """Search bar, action buttons and table shared by every autorun category.

    The visible category is switched by `AutorunPage`: the view itself only renders the entries
    it is given, so one table (and one set of buttons) is reused for Run, RunOnce, Winlogon, …,
    the startup folders and the policy keys.
    """

    def __init__(self, page: "AutorunPage"):
        super().__init__()
        self.page = page
        self._entries: list[dict] = []
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 12, 0, 0)
        lay.setSpacing(10)

        bar = QHBoxLayout()
        bar.setSpacing(8)
        self.search = search_box(REG_PLACEHOLDER)
        self.search.textChanged.connect(self.apply_filter)
        bar.addWidget(self.search)
        self.risky_only = QCheckBox("Только подозрительные")
        self.risky_only.toggled.connect(self.apply_filter)
        bar.addWidget(self.risky_only)
        bar.addStretch(1)
        lay.addLayout(bar)

        actions = QHBoxLayout()
        actions.setSpacing(8)
        self.remove_btn = make_button("Удалить из автозапуска", "danger")
        self.remove_btn.clicked.connect(page._remove_selected)
        self.open_btn = make_button("Открыть папку", "ghost")
        self.open_btn.clicked.connect(page._open_location)
        self.props_btn = make_button("Свойства", "ghost")
        self.props_btn.clicked.connect(page._show_properties)
        self.refresh_btn = make_button("Обновить", "ghost")
        self.refresh_btn.clicked.connect(page._load_autoruns)
        for b in (self.remove_btn, self.open_btn, self.props_btn):
            actions.addWidget(b)
        actions.addStretch(1)
        self.status = QLabel("")
        self.status.setObjectName("dim")
        actions.addWidget(self.status)
        actions.addWidget(self.refresh_btn)
        lay.addLayout(actions)

        self.table = make_table(
            ["Риск", "Название", "Команда", "Расположение", "Файл"],
            stretch_col=2, widths={0: 84, 1: 215, 3: 225, 4: 92}, min_height=360,
        )
        self.table.itemSelectionChanged.connect(page._update_autorun_buttons)
        self.table.cellDoubleClicked.connect(lambda *_: page._show_properties())
        self.table.customContextMenuRequested.connect(page._autorun_menu)
        lay.addWidget(table_card(self.table), 1)
        self.hint = QLabel(REG_HINT)
        self.hint.setObjectName("dim")
        self.hint.setWordWrap(True)
        lay.addWidget(self.hint)

    @staticmethod
    def entry_key(entry: dict | None):
        if not entry:
            return None
        item = entry["item"]
        return (item.location, item.name, item.command)

    def configure(self, hint: str, placeholder: str):
        """Apply category-specific hint text and search placeholder."""
        self.hint.setText(hint)
        self.search.setPlaceholderText(placeholder)

    def set_entries(self, entries: list[dict], select_key=None):
        self._entries = list(entries)
        rows = []
        for entry in self._entries:
            item: autorun.AutorunItem = entry["item"]
            sev = entry["sev"]
            risk_text = SEV_RU.get(sev, "—")
            if item.exists is True:
                file_text, file_color = "Найден", COLOR_OK
            elif item.exists is False:
                file_text, file_color = "Не найден", COLOR_WARN
            else:
                file_text, file_color = "—", COLOR_MUTED
            reasons = entry.get("reasons") or []
            command = item.command
            rows.append(
                [
                    cell(risk_text, SEV_COLOR.get(sev, COLOR_MUTED), data=entry, bold=bool(sev),
                         tooltip="\n".join(reasons) if reasons else ""),
                    cell(item.name, "#ffffff", bold=True, tooltip=item.name),
                    cell(command, None, tooltip=command),
                    cell(item.location, COLOR_MUTED, tooltip=item.location),
                    cell(file_text, file_color),
                ]
            )
        set_rows(self.table, rows)
        if select_key is not None:
            for r, entry in enumerate(self._entries):
                if self.entry_key(entry) == select_key:
                    self.table.selectRow(r)
                    break
        self.apply_filter()
        high = sum(1 for e in self._entries if e["sev"] == "high")
        self.status.setText(f"Записей: {len(self._entries)} · подозрительных: {high}")

    def apply_filter(self):
        filter_table(self.table, self.search.text(), [1, 2, 3])
        if self.risky_only.isChecked():
            for r in range(self.table.rowCount()):
                item = self.table.item(r, 0)
                entry = item.data(Qt.UserRole) if item else None
                if not entry or not entry.get("sev"):
                    self.table.setRowHidden(r, True)

    def selected_entry(self) -> dict | None:
        data = selected_data(self.table)
        return data if isinstance(data, dict) else None

    def update_buttons(self, loading: bool):
        entry = self.selected_entry()
        has_file = bool(entry and entry["item"].executable and entry["item"].exists)
        for b in (self.remove_btn, self.open_btn, self.props_btn):
            b.setEnabled(entry is not None and not loading)
        self.props_btn.setEnabled(has_file and not loading)

    def set_loading(self, loading: bool):
        self.refresh_btn.setEnabled(not loading)


class AutorunPage(BasePage):
    title = "Автозапуск"

    def __init__(self, main):
        super().__init__(main)
        self._entries: list[dict] = []
        self._by_category: dict[str, list[dict]] = {key: [] for key, _label in autorun.AUTORUN_CATEGORIES}
        self._state: dict[str, dict] = {
            key: {"search": "", "risky": False, "selected": None}
            for key, _label in autorun.AUTORUN_CATEGORIES
        }
        self._category = "run"
        self._autoruns_scanning = False
        self._tasks: list[dict] = []
        self._tasks_loaded = False
        self._pending_autorun_reload = False
        self._pending_task_reload = False

        header = PageHeader(
            "Автозапуск",
            "Программы, запускаемые при входе в систему: раздельно по категориям Run, RunOnce, Winlogon, "
            "AppInit_DLLs, политикам, папкам автозагрузки и задачам планировщика.",
        )
        self.lay.addWidget(header)

        # ------------------------- top-level tabs -------------------------
        self.tabs = QTabBar()
        self.tabs.setDrawBase(False)
        self.tabs.setExpanding(False)
        for _key, label in TOP_TABS:
            self.tabs.addTab(label)
        self.lay.addWidget(self.tabs)

        # ------------------------- autorun panel -------------------------
        self._autorun_panel = QWidget()
        a_lay = QVBoxLayout(self._autorun_panel)
        a_lay.setContentsMargins(0, 0, 0, 0)
        a_lay.setSpacing(0)

        self.reg_tabs = QTabBar()
        self.reg_tabs.setObjectName("subTabs")
        self.reg_tabs.setDrawBase(False)
        self.reg_tabs.setExpanding(False)
        for _key, label in REG_TABS:
            self.reg_tabs.addTab(label)
        a_lay.addWidget(self.reg_tabs)

        self.view = AutorunListView(self)
        a_lay.addWidget(self.view, 1)
        self.lay.addWidget(self._autorun_panel, 1)

        # ------------------------- tasks panel -------------------------
        self._tasks_panel = QWidget()
        t_lay = QVBoxLayout(self._tasks_panel)
        t_lay.setContentsMargins(0, 12, 0, 0)
        t_lay.setSpacing(10)
        t_bar = QHBoxLayout()
        t_bar.setSpacing(8)
        self.task_search = search_box("Поиск по имени, папке, действию…")
        self.task_search.textChanged.connect(lambda: filter_table(self.task_table, self.task_search.text(), [1, 2, 3, 6]))
        t_bar.addWidget(self.task_search)
        t_bar.addStretch(1)
        self.task_refresh_btn = make_button("Обновить", "ghost")
        self.task_refresh_btn.clicked.connect(self._load_tasks)
        t_bar.addWidget(self.task_refresh_btn)
        t_lay.addLayout(t_bar)

        t_actions = QHBoxLayout()
        t_actions.setSpacing(8)
        self.task_run_btn = make_button("Запустить", "success")
        self.task_run_btn.clicked.connect(lambda: self._task_action("run"))
        self.task_stop_btn = make_button("Остановить", "default")
        self.task_stop_btn.clicked.connect(lambda: self._task_action("stop"))
        self.task_enable_btn = make_button("Включить", "default")
        self.task_enable_btn.clicked.connect(lambda: self._task_action("enable"))
        self.task_disable_btn = make_button("Отключить", "default")
        self.task_disable_btn.clicked.connect(lambda: self._task_action("disable"))
        self.task_delete_btn = make_button("Удалить", "danger")
        self.task_delete_btn.clicked.connect(lambda: self._task_action("delete"))
        for b in (self.task_run_btn, self.task_stop_btn, self.task_enable_btn, self.task_disable_btn,
                  self.task_delete_btn):
            t_actions.addWidget(b)
        t_actions.addStretch(1)
        self.task_status = QLabel("")
        self.task_status.setObjectName("dim")
        t_actions.addWidget(self.task_status)
        t_lay.addLayout(t_actions)

        self.task_table = make_table(
            ["Состояние", "Имя", "Папка", "Действие", "Триггеры", "Автор", "Описание"],
            stretch_col=6, widths={0: 102, 1: 210, 2: 160, 3: 280, 4: 120, 5: 120}, min_height=360,
        )
        self.task_table.itemSelectionChanged.connect(self._task_selection_changed)
        self.task_table.customContextMenuRequested.connect(self._task_menu)
        t_lay.addWidget(table_card(self.task_table), 1)
        t_hint = QLabel("Удаление задач планировщика необратимо. Будьте осторожны с задачами Microsoft\\Windows.")
        t_hint.setObjectName("dim")
        t_hint.setWordWrap(True)
        t_lay.addWidget(t_hint)
        self._tasks_panel.hide()
        self.lay.addWidget(self._tasks_panel, 1)

        # Comfortable aliases for the default «Run» category (used by self-test/smoke checks).
        self.table = self.view.table
        self.search = self.view.search
        self.risky_only = self.view.risky_only
        self.remove_btn = self.view.remove_btn
        self.open_btn = self.view.open_btn
        self.props_btn = self.view.props_btn
        self.refresh_btn = self.view.refresh_btn
        self.autorun_status = self.view.status

        self.tabs.currentChanged.connect(self._on_tab_changed)
        self.reg_tabs.currentChanged.connect(self._on_reg_tab_changed)
        self._update_autorun_buttons()
        self._update_task_buttons()

    # ==================================================================
    # Tabs and category switching
    # ==================================================================
    def _top_key(self) -> str:
        index = self.tabs.currentIndex()
        return TOP_TABS[index][0] if 0 <= index < len(TOP_TABS) else "registry"

    def _registry_key(self) -> str:
        index = self.reg_tabs.currentIndex()
        return REG_TABS[index][0] if 0 <= index < len(REG_TABS) else "run"

    def _on_tab_changed(self, index: int):
        top = TOP_TABS[index][0] if 0 <= index < len(TOP_TABS) else "registry"
        if top == "tasks":
            self._save_state(self._category)
            self._autorun_panel.hide()
            self._tasks_panel.show()
            self._update_autorun_buttons()
            self._update_task_buttons()
            if not self._tasks_loaded and not self._loading:
                self._load_tasks()
            return
        self._tasks_panel.hide()
        self._autorun_panel.show()
        self.reg_tabs.setVisible(top == "registry")
        self._activate_category("startup" if top == "startup" else self._registry_key())
        self._update_task_buttons()

    def _on_reg_tab_changed(self, _index: int):
        if self._top_key() != "registry":
            return
        self._activate_category(self._registry_key())

    def _save_state(self, key: str):
        state = self._state.setdefault(key, {"search": "", "risky": False, "selected": None})
        state["search"] = self.view.search.text()
        state["risky"] = self.view.risky_only.isChecked()
        state["selected"] = AutorunListView.entry_key(self.view.selected_entry())

    def _activate_category(self, key: str):
        if key != self._category:
            self._save_state(self._category)
            self._category = key
        self._render_category(key)

    def _render_category(self, key: str):
        state = self._state.setdefault(key, {"search": "", "risky": False, "selected": None})
        startup = key == "startup"
        self.view.configure(
            hint=STARTUP_HINT if startup else REG_HINT,
            placeholder=STARTUP_PLACEHOLDER if startup else REG_PLACEHOLDER,
        )
        self.view.search.blockSignals(True)
        self.view.search.setText(state["search"])
        self.view.search.blockSignals(False)
        self.view.risky_only.blockSignals(True)
        self.view.risky_only.setChecked(bool(state["risky"]))
        self.view.risky_only.blockSignals(False)
        self.view.set_entries(self._by_category.get(key, []), select_key=state["selected"])
        if self._autoruns_scanning:
            self.view.status.setText("Сканирование…")
        self._update_autorun_buttons()

    # ==================================================================
    # Autoruns
    # ==================================================================
    def _load_autoruns(self):
        if self._loading:
            return
        self._autoruns_scanning = True
        self.view.set_loading(True)
        self.view.status.setText("Сканирование…")

        def work():
            groups = autorun.get_autoruns_by_category()
            entries = []
            for category, items in groups.items():
                for item in items:
                    sev, reasons = autorun.autorun_risk(item)
                    entries.append({"item": item, "sev": sev, "reasons": reasons, "category": category})
            return entries

        self.run(work, on_done=self._autoruns_done, on_error=self._autoruns_error,
                 on_finished=self._autoruns_finish)
        self._update_autorun_buttons()

    def _autoruns_done(self, entries: list[dict]):
        self._autoruns_scanning = False
        self._save_state(self._category)
        self._entries = entries
        grouped: dict[str, list[dict]] = {key: [] for key, _label in autorun.AUTORUN_CATEGORIES}
        for entry in entries:
            item: autorun.AutorunItem = entry["item"]
            category = entry.get("category") or item.category
            grouped.setdefault(category, []).append(entry)
        for items in grouped.values():
            items.sort(key=lambda e: (SEV_RANK.get(e["sev"], 2), e["item"].location.lower(),
                                      e["item"].name.lower()))
        self._by_category = grouped
        self._render_category(self._category)
        self._update_autorun_buttons()

    def _autoruns_error(self, msg: str):
        self._autoruns_scanning = False
        self.view.status.setText(f"Ошибка: {msg[:80]}")
        self.notify(f"Не удалось прочитать автозапуск: {msg}", "bad")

    def _autoruns_finish(self):
        self.view.set_loading(False)
        self._update_autorun_buttons()
        if self._pending_autorun_reload:
            self._pending_autorun_reload = False
            self._load_autoruns()
        elif self._top_key() == "tasks" and not self._tasks_loaded and not self._loading:
            self._load_tasks()

    def _update_autorun_buttons(self):
        self.view.update_buttons(self._loading)

    def _remove_selected(self):
        entry = self.view.selected_entry()
        if not entry or self._loading:
            return
        item: autorun.AutorunItem = entry["item"]
        detail = item.command
        if entry.get("reasons"):
            detail += "\n\nПричины: " + "; ".join(entry["reasons"])
        if item.kind == "startup":
            detail += "\n\nФайл будет перемещён в карантин totalityX."
        if self.main.config.get("confirm_actions", True):
            if not confirm(self, "Удаление из автозапуска", f"Удалить запись «{item.name}»?", "Удалить",
                           danger=True, detail=detail):
                return
        self._save_state(self._category)
        self.run(lambda: autorun.remove_autorun(item), on_done=self._remove_done, on_finished=self._autoruns_finish)
        self._update_autorun_buttons()

    def _remove_done(self, result: tuple[bool, str]):
        ok, msg = result
        self.notify(msg if ok else f"Не удалось: {msg}", "ok" if ok else "bad")
        self._pending_autorun_reload = True

    def _open_location(self):
        entry = self.view.selected_entry()
        if not entry:
            return
        item: autorun.AutorunItem = entry["item"]
        target = item.executable
        try:
            if item.kind == "startup" and item.file_path:
                winapi.open_file_location(item.file_path)
            elif target and item.exists:
                winapi.open_file_location(target)
            else:
                info(self, "Файл не найден", f"Не удалось найти файл для записи «{item.name}».", item.command)
        except Exception as exc:
            self.notify(f"Не удалось открыть папку: {exc}", "bad")

    def _show_properties(self):
        entry = self.view.selected_entry()
        if not entry:
            return
        item: autorun.AutorunItem = entry["item"]
        if item.executable and item.exists:
            winapi.show_file_properties(item.executable)
        else:
            info(self, "Файл недоступен", f"Файл для записи «{item.name}» не найден.", item.command)

    def _copy(self, text: str):
        QApplication.clipboard().setText(text or "")
        self.notify("Скопировано в буфер обмена", "ok")

    def _autorun_menu(self, pos):
        entry = self.view.selected_entry()
        if not entry:
            return
        item: autorun.AutorunItem = entry["item"]
        menu = QMenu(self)
        menu.addAction("Удалить из автозапуска", self._remove_selected)
        menu.addAction("Открыть папку", self._open_location)
        if item.executable and item.exists:
            menu.addAction("Свойства файла", self._show_properties)
        menu.addSeparator()
        menu.addAction("Копировать команду", lambda: self._copy(item.command))
        menu.addAction("Копировать расположение", lambda: self._copy(item.location))
        menu.exec(self.view.table.viewport().mapToGlobal(pos))

    # ==================================================================
    # Scheduled tasks
    # ==================================================================
    def _load_tasks(self):
        if self._loading:
            return
        self.task_refresh_btn.setEnabled(False)
        self.task_status.setText("Загрузка задач планировщика…")

        def done(tasks):
            self._tasks = tasks
            self._tasks_loaded = True
            self._render_tasks()

        self.run(scheduler.list_tasks, on_done=done,
                 on_error=lambda msg: (self.task_status.setText(f"Ошибка: {msg[:80]}"),
                                       self.notify(f"Планировщик: {msg}", "bad")),
                 on_finished=self._tasks_finish)
        self._update_task_buttons()

    def _tasks_finish(self):
        self.task_refresh_btn.setEnabled(True)
        self._update_task_buttons()
        if self._pending_task_reload:
            self._pending_task_reload = False
            self._load_tasks()

    def _render_tasks(self):
        selected = selected_data(self.task_table)
        sel_full = selected.get("full_name") if isinstance(selected, dict) else None
        rows = []
        for task in self._tasks:
            state = task.get("state", "Unknown")
            if state == "Running":
                st_color = COLOR_OK
            elif state == "Disabled":
                st_color = COLOR_MUTED
            elif state == "Ready":
                st_color = COLOR_ACCENT
            else:
                st_color = COLOR_WARN
            rows.append(
                [
                    cell(task.get("state_ru", state), st_color, data=task),
                    cell(task["name"], "#ffffff", bold=True, tooltip=task["name"]),
                    cell(task["path"], COLOR_MUTED, tooltip=task["path"]),
                    cell(task.get("actions", ""), None, tooltip=task.get("actions", "")),
                    cell(task.get("triggers", ""), COLOR_MUTED),
                    cell(task.get("author", ""), COLOR_MUTED),
                    cell(task.get("description", ""), COLOR_MUTED, tooltip=task.get("description", "")),
                ]
            )
        set_rows(self.task_table, rows)
        if sel_full:
            for r, task in enumerate(self._tasks):
                if task.get("full_name") == sel_full:
                    self.task_table.selectRow(r)
                    break
        filter_table(self.task_table, self.task_search.text(), [1, 2, 3, 6])
        self.task_status.setText(f"Задач: {len(self._tasks)}")
        self._update_task_buttons()

    def _selected_task(self) -> dict | None:
        data = selected_data(self.task_table)
        return data if isinstance(data, dict) else None

    def _task_selection_changed(self):
        self._update_task_buttons()

    def _update_task_buttons(self):
        task = self._selected_task()
        enabled = task is not None and not self._loading and self._top_key() == "tasks"
        for b in (self.task_run_btn, self.task_stop_btn, self.task_enable_btn, self.task_disable_btn,
                  self.task_delete_btn):
            b.setEnabled(enabled)

    def _task_action(self, action: str):
        task = self._selected_task()
        if not task or self._loading:
            return
        name = task.get("full_name") or task.get("name")
        if action == "delete":
            if self.main.config.get("confirm_actions", True):
                if not confirm(
                    self, "Удаление задачи планировщика", f"Удалить задачу «{name}»?",
                    "Удалить задачу", danger=True,
                    detail="Удаление задачи необратимо. Задачи из папки Microsoft\\Windows могут быть важны для работы Windows.",
                ):
                    return
        elif action == "stop" and self.main.config.get("confirm_actions", True):
            if not confirm(self, "Остановка задачи", f"Остановить выполнение задачи «{name}»?", "Остановить"):
                return

        def done(result):
            ok, msg = result
            self.notify(f"{task.get('name')}: {msg}" if ok else f"Ошибка: {msg}", "ok" if ok else "bad")
            self._pending_task_reload = True

        self.run(lambda: scheduler.task_action(task, action), on_done=done,
                 on_error=lambda msg: self.notify(f"Ошибка: {msg}", "bad"),
                 on_finished=self._tasks_finish)
        self._update_task_buttons()

    def _task_menu(self, pos):
        task = self._selected_task()
        if not task:
            return
        menu = QMenu(self)
        menu.addAction("Запустить", lambda: self._task_action("run"))
        menu.addAction("Остановить", lambda: self._task_action("stop"))
        menu.addSeparator()
        menu.addAction("Включить", lambda: self._task_action("enable"))
        menu.addAction("Отключить", lambda: self._task_action("disable"))
        menu.addSeparator()
        menu.addAction("Копировать действие", lambda: self._copy(task.get("actions", "")))
        menu.addAction("Удалить задачу", lambda: self._task_action("delete"))
        menu.exec(self.task_table.viewport().mapToGlobal(pos))

    # ==================================================================
    # Lifecycle
    # ==================================================================
    def on_show(self):
        if self._loaded:
            return
        self._loaded = True
        self._load_autoruns()
