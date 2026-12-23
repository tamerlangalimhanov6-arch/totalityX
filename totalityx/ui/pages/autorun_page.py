"""Autorun page: registry/startup entries and scheduled tasks."""
from __future__ import annotations

from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtGui import QAction
from PySide6.QtWidgets import QApplication, QCheckBox, QHBoxLayout, QLabel, QMenu, QTabWidget, QVBoxLayout, QWidget

from ...core import autorun, scheduler, winapi
from ..widgets import (
    COLOR_BAD, COLOR_MUTED, COLOR_OK, COLOR_WARN, PageHeader, cell, confirm, filter_table, info,
    make_button, make_table, run_task, search_box, select_row_by_data, selected_data, set_rows,
    table_card,
)
from .base import BasePage

TYPE_RU = {
    "registry": "Реестр",
    "winlogon": "Winlogon",
    "appinit": "AppInit_DLLs",
    "startup": "Автозагрузка",
}
SEV_RU = {"high": "Высокий", "medium": "Средний"}
SEV_COLOR = {"high": COLOR_BAD, "medium": COLOR_WARN}
SEV_RANK = {"high": 0, "medium": 1, None: 2}


class AutorunPage(BasePage):
    title = "Автозапуск"

    def __init__(self, main):
        super().__init__(main)
        self._entries: list[dict] = []
        self._tasks: list[dict] = []
        self._tasks_loaded = False
        self._pending_autorun_reload = False
        self._pending_task_reload = False

        header = PageHeader(
            "Автозапуск",
            "Программы, запускаемые при входе в систему (реестр, Winlogon, AppInit_DLLs, папки автозагрузки) и задачи планировщика.",
        )
        self.lay.addWidget(header)

        self.tabs = QTabWidget()
        self.lay.addWidget(self.tabs, 1)

        # ------------------------- autoruns tab -------------------------
        a_tab = QWidget()
        a_lay = QVBoxLayout(a_tab)
        a_lay.setContentsMargins(0, 12, 0, 0)
        a_lay.setSpacing(10)
        a_bar = QHBoxLayout()
        a_bar.setSpacing(8)
        self.search = search_box("Поиск по названию, команде, расположению…")
        self.search.textChanged.connect(self._apply_filter)
        a_bar.addWidget(self.search)
        self.risky_only = QCheckBox("Только подозрительные")
        self.risky_only.toggled.connect(self._apply_filter)
        a_bar.addWidget(self.risky_only)
        a_bar.addStretch(1)
        a_lay.addLayout(a_bar)

        a_actions = QHBoxLayout()
        a_actions.setSpacing(8)
        self.remove_btn = make_button("Удалить из автозапуска", "danger")
        self.remove_btn.clicked.connect(self._remove_selected)
        self.open_btn = make_button("Открыть папку", "ghost")
        self.open_btn.clicked.connect(self._open_location)
        self.props_btn = make_button("Свойства", "ghost")
        self.props_btn.clicked.connect(self._show_properties)
        self.refresh_btn = make_button("Обновить", "ghost")
        self.refresh_btn.clicked.connect(self._load_autoruns)
        for b in (self.remove_btn, self.open_btn, self.props_btn):
            a_actions.addWidget(b)
        a_actions.addStretch(1)
        self.autorun_status = QLabel("")
        self.autorun_status.setObjectName("dim")
        a_actions.addWidget(self.autorun_status)
        a_actions.addWidget(self.refresh_btn)
        a_lay.addLayout(a_actions)

        self.table = make_table(
            ["Риск", "Тип", "Название", "Команда", "Расположение", "Файл"],
            stretch_col=3, widths={0: 84, 1: 104, 2: 200, 4: 215, 5: 90}, min_height=360,
        )
        self.table.itemSelectionChanged.connect(self._autorun_selection_changed)
        self.table.cellDoubleClicked.connect(lambda *_: self._show_properties())
        self.table.customContextMenuRequested.connect(self._autorun_menu)
        a_lay.addWidget(table_card(self.table), 1)
        hint = QLabel("Файлы из папок автозагрузки при удалении перемещаются в карантин, а не стираются безвозвратно.")
        hint.setObjectName("dim")
        a_lay.addWidget(hint)
        self.tabs.addTab(a_tab, "Автозапуск")

        # ------------------------- tasks tab -------------------------
        t_tab = QWidget()
        t_lay = QVBoxLayout(t_tab)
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
        t_lay.addWidget(t_hint)
        self.tabs.addTab(t_tab, "Планировщик задач")

        self._update_autorun_buttons()
        self._update_task_buttons()

    # ==================================================================
    # Autoruns
    # ==================================================================
    def _load_autoruns(self):
        if self._loading:
            return
        self.refresh_btn.setEnabled(False)
        self.autorun_status.setText("Сканирование…")

        def work():
            groups = autorun.get_all_autoruns()
            entries = []
            for items in groups.values():
                for item in items:
                    sev, reasons = autorun.autorun_risk(item)
                    entries.append({"item": item, "sev": sev, "reasons": reasons})
            entries.sort(key=lambda e: (SEV_RANK.get(e["sev"], 2), e["item"].location.lower(), e["item"].name.lower()))
            return entries

        self.run(work, on_done=self._autoruns_done, on_error=self._autoruns_error,
                 on_finished=self._autoruns_finish)
        self._update_autorun_buttons()

    def _autoruns_done(self, entries: list[dict]):
        self._entries = entries
        selected = selected_data(self.table)
        sel_key = (selected["item"].location, selected["item"].name, selected["item"].command) if selected else None
        rows = []
        for entry in entries:
            item: autorun.AutorunItem = entry["item"]
            sev = entry["sev"]
            risk_text = SEV_RU.get(sev, "—")
            if item.exists is True:
                file_text, file_color = "Найден", COLOR_OK
            elif item.exists is False:
                file_text, file_color = "Не найден", COLOR_WARN
            else:
                file_text, file_color = "—", COLOR_MUTED
            command = item.command
            tip = command
            if entry["reasons"]:
                tip = command + "\n\n" + "\n".join("• " + r for r in entry["reasons"])
            rows.append(
                [
                    cell(risk_text, SEV_COLOR.get(sev, COLOR_MUTED), data=entry, bold=bool(sev),
                         tooltip="\n".join(entry["reasons"]) if entry["reasons"] else ""),
                    cell(TYPE_RU.get(item.kind, item.kind), COLOR_MUTED),
                    cell(item.name, "#ffffff", bold=True, tooltip=item.name),
                    cell(command, None, tooltip=tip),
                    cell(item.location, COLOR_MUTED, tooltip=item.location),
                    cell(file_text, file_color),
                ]
            )
        set_rows(self.table, rows)
        if sel_key:
            for r, entry in enumerate(entries):
                it = entry["item"]
                if (it.location, it.name, it.command) == sel_key:
                    self.table.selectRow(r)
                    break
        self._apply_filter()
        high = sum(1 for e in entries if e["sev"] == "high")
        self.autorun_status.setText(f"Записей: {len(entries)} · подозрительных: {high}")
        self._update_autorun_buttons()

    def _autoruns_error(self, msg: str):
        self.autorun_status.setText(f"Ошибка: {msg[:80]}")
        self.notify(f"Не удалось прочитать автозапуск: {msg}", "bad")

    def _autoruns_finish(self):
        self.refresh_btn.setEnabled(True)
        self._update_autorun_buttons()
        if self._pending_autorun_reload:
            self._pending_autorun_reload = False
            self._load_autoruns()

    def _apply_filter(self):
        filter_table(self.table, self.search.text(), [2, 3, 4, 1])
        if self.risky_only.isChecked():
            for r in range(self.table.rowCount()):
                item = self.table.item(r, 0)
                entry = item.data(Qt.UserRole) if item else None
                if not entry or not entry.get("sev"):
                    self.table.setRowHidden(r, True)

    def _selected_entry(self) -> dict | None:
        data = selected_data(self.table)
        return data if isinstance(data, dict) else None

    def _autorun_selection_changed(self):
        self._update_autorun_buttons()

    def _update_autorun_buttons(self):
        entry = self._selected_entry()
        has_file = bool(entry and entry["item"].executable and entry["item"].exists)
        for b in (self.remove_btn, self.open_btn, self.props_btn):
            b.setEnabled(entry is not None and not self._loading)
        self.props_btn.setEnabled(has_file and not self._loading)

    def _remove_selected(self):
        entry = self._selected_entry()
        if not entry or self._loading:
            return
        item: autorun.AutorunItem = entry["item"]
        detail = item.command
        if entry["reasons"]:
            detail += "\n\nПричины: " + "; ".join(entry["reasons"])
        if item.kind == "startup":
            detail += "\n\nФайл будет перемещён в карантин totalityX."
        if self.main.config.get("confirm_actions", True):
            if not confirm(self, "Удаление из автозапуска", f"Удалить запись «{item.name}»?", "Удалить",
                           danger=True, detail=detail):
                return
        self.run(lambda: autorun.remove_autorun(item), on_done=self._remove_done, on_finished=self._autoruns_finish)
        self._update_autorun_buttons()

    def _remove_done(self, result: tuple[bool, str]):
        ok, msg = result
        self.notify(msg if ok else f"Не удалось: {msg}", "ok" if ok else "bad")
        self._pending_autorun_reload = True

    def _open_location(self):
        entry = self._selected_entry()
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
        entry = self._selected_entry()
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
        entry = self._selected_entry()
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
        menu.exec(self.table.viewport().mapToGlobal(pos))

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
                st_color = COLOR_INFO_OR_ACCENT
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
        enabled = task is not None and not self._loading and self.tabs.currentIndex() == 1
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
    def _on_tab_changed(self, index: int):
        self._update_task_buttons()
        self._update_autorun_buttons()
        if index == 1 and not self._tasks_loaded and not self._loading:
            self._load_tasks()

    def on_show(self):
        if self._loaded:
            return
        self._loaded = True
        self.tabs.currentChanged.connect(self._on_tab_changed)
        self._load_autoruns()


COLOR_INFO_OR_ACCENT = "#b3a4ff"
