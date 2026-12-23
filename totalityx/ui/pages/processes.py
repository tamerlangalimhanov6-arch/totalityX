"""Task manager page: processes and services."""
from __future__ import annotations

import time
from datetime import datetime

import psutil
from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QAction
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QHBoxLayout, QLabel, QMenu, QTabWidget, QVBoxLayout, QWidget,
)

from ...core import taskmanager, winapi
from ..widgets import (
    COLOR_BAD, COLOR_MUTED, COLOR_OK, COLOR_WARN, PageHeader, cell, confirm, filter_table, info,
    make_button, make_table, run_task, search_box, select_row_by_data, selected_data, set_rows,
    table_card, default_error,
)
from .base import BasePage


class ProcessesPage(BasePage):
    title = "Диспетчер задач"

    def __init__(self, main):
        super().__init__(main)
        self._procs: list[dict] = []
        self._services: list[dict] = []
        self._refreshing = False
        self._proc_error_shown = False
        self._pending_svc_reload = False

        header = PageHeader("Диспетчер задач", "Управление процессами и службами Windows: завершение, заморозка, приоритеты, критичность.")
        self.lay.addWidget(header)

        self.tabs = QTabWidget()
        self.lay.addWidget(self.tabs, 1)

        # ================= processes tab =================
        proc_tab = QWidget()
        p = QVBoxLayout(proc_tab)
        p.setContentsMargins(0, 12, 0, 0)
        p.setSpacing(10)
        bar = QHBoxLayout()
        bar.setSpacing(8)
        self.search = search_box("Поиск по имени, PID, пользователю, описанию…")
        self.search.textChanged.connect(self._apply_proc_filter)
        bar.addWidget(self.search)
        self.auto_chk = QCheckBox("Автообновление (3 с)")
        self.auto_chk.setChecked(True)
        bar.addWidget(self.auto_chk)
        bar.addStretch(1)
        self.refresh_btn = make_button("Обновить", "ghost")
        self.refresh_btn.clicked.connect(lambda: self._refresh_processes(manual=True))
        bar.addWidget(self.refresh_btn)
        p.addLayout(bar)

        actions = QHBoxLayout()
        actions.setSpacing(8)
        self.kill_btn = make_button("Завершить", "danger")
        self.kill_btn.clicked.connect(self._kill_selected)
        self.freeze_btn = make_button("Заморозить", "default")
        self.freeze_btn.clicked.connect(self._toggle_freeze)
        self.critical_btn = make_button("Сделать критическим", "default")
        self.critical_btn.clicked.connect(self._toggle_critical)
        for b in (self.kill_btn, self.freeze_btn, self.critical_btn):
            actions.addWidget(b)
        self.priority_combo = QComboBox()
        self.priority_combo.setMinimumWidth(180)
        for label, value in taskmanager.PRIORITIES:
            self.priority_combo.addItem(label, value)
        actions.addWidget(self.priority_combo)
        self.priority_btn = make_button("Применить", "ghost")
        self.priority_btn.clicked.connect(self._apply_priority)
        actions.addWidget(self.priority_btn)
        actions.addStretch(1)
        self.proc_status = QLabel("")
        self.proc_status.setObjectName("dim")
        actions.addWidget(self.proc_status)
        p.addLayout(actions)

        self.proc_table = make_table(
            ["PID", "Имя", "ЦП, %", "Память", "Пользователь", "Состояние", "Крит.", "Описание"],
            stretch_col=7, widths={0: 64, 1: 190, 2: 62, 3: 98, 4: 130, 5: 104, 6: 48}, min_height=360,
        )
        self.proc_table.itemSelectionChanged.connect(self._proc_selection_changed)
        self.proc_table.cellDoubleClicked.connect(lambda *_: self._show_properties())
        self.proc_table.customContextMenuRequested.connect(self._proc_menu)
        p.addWidget(table_card(self.proc_table), 1)
        hint = QLabel("Двойной клик — свойства файла. «Критический» процесс при завершении вызовет синий экран (BSOD).")
        hint.setObjectName("dim")
        p.addWidget(hint)
        self.tabs.addTab(proc_tab, "Процессы")

        # ================= services tab =================
        svc_tab = QWidget()
        s = QVBoxLayout(svc_tab)
        s.setContentsMargins(0, 12, 0, 0)
        s.setSpacing(10)
        sbar = QHBoxLayout()
        sbar.setSpacing(8)
        self.svc_search = search_box("Поиск по имени, описанию, пути…")
        self.svc_search.textChanged.connect(self._apply_svc_filter)
        sbar.addWidget(self.svc_search)
        self.svc_running_only = QCheckBox("Только запущенные")
        self.svc_running_only.toggled.connect(self._apply_svc_filter)
        sbar.addWidget(self.svc_running_only)
        sbar.addStretch(1)
        self.svc_refresh_btn = make_button("Обновить", "ghost")
        self.svc_refresh_btn.clicked.connect(self._load_services)
        sbar.addWidget(self.svc_refresh_btn)
        s.addLayout(sbar)

        sactions = QHBoxLayout()
        sactions.setSpacing(8)
        self.svc_start_btn = make_button("Запустить", "success")
        self.svc_start_btn.clicked.connect(lambda: self._service_action("start"))
        self.svc_stop_btn = make_button("Остановить", "default")
        self.svc_stop_btn.clicked.connect(lambda: self._service_action("stop"))
        self.svc_restart_btn = make_button("Перезапустить", "default")
        self.svc_restart_btn.clicked.connect(lambda: self._service_action("restart"))
        self.svc_delete_btn = make_button("Удалить", "danger")
        self.svc_delete_btn.clicked.connect(lambda: self._service_action("delete"))
        for b in (self.svc_start_btn, self.svc_stop_btn, self.svc_restart_btn, self.svc_delete_btn):
            sactions.addWidget(b)
        sactions.addStretch(1)
        self.svc_status = QLabel("")
        self.svc_status.setObjectName("dim")
        sactions.addWidget(self.svc_status)
        s.addLayout(sactions)

        self.svc_table = make_table(
            ["Имя", "Отображаемое имя", "Состояние", "Тип запуска", "Пользователь", "Путь к исполняемому файлу"],
            stretch_col=5, widths={0: 190, 1: 240, 2: 115, 3: 125, 4: 120}, min_height=360,
        )
        self.svc_table.itemSelectionChanged.connect(self._svc_selection_changed)
        self.svc_table.customContextMenuRequested.connect(self._svc_menu)
        s.addWidget(table_card(self.svc_table), 1)
        self.tabs.addTab(svc_tab, "Службы")

        self.timer = QTimer(self)
        self.timer.setInterval(3000)
        self.timer.timeout.connect(self._tick)
        self._update_proc_buttons()

    # ==================================================================
    # Processes
    # ==================================================================
    def _refresh_processes(self, manual: bool = False):
        if self._refreshing:
            return
        self._refreshing = True
        self.refresh_btn.setEnabled(False)
        if not self._procs:
            self.proc_status.setText("Загрузка списка процессов…")

        def done(procs):
            self._procs = procs
            self._proc_error_shown = False
            self._render_processes()

        def error(msg: str):
            self.proc_status.setText(f"Ошибка: {msg[:80]}")
            if manual and not self._proc_error_shown:
                self._proc_error_shown = True
                default_error(self, msg, "Не удалось получить список процессов")

        def finish():
            self._refreshing = False
            self.refresh_btn.setEnabled(True)

        run_task(self, taskmanager.list_processes, on_done=done, on_error=error, on_finished=finish)

    def _render_processes(self):
        selected = selected_data(self.proc_table)
        selected_pid = selected.get("pid") if isinstance(selected, dict) else None
        rows = []
        for proc in self._procs:
            cpu = proc.get("cpu", 0.0)
            critical = proc.get("critical")
            crit_text = "Да" if critical else ""
            status = "Заморожен" if proc.get("suspended") else "Работает"
            rows.append(
                [
                    cell(proc["pid"], COLOR_MUTED, data=proc),
                    cell(proc["name"], "#ffffff", bold=True),
                    cell(f"{cpu:.1f}", COLOR_WARN if cpu >= 50 else COLOR_MUTED),
                    cell(winapi.format_bytes(proc.get("memory_mb", 0) * 1024 * 1024), None),
                    cell(proc.get("user") or "—", COLOR_MUTED),
                    cell(status, COLOR_WARN if proc.get("suspended") else COLOR_OK),
                    cell(crit_text, COLOR_BAD if critical else None, bold=bool(critical)),
                    cell(proc.get("description") or "", COLOR_MUTED),
                ]
            )
        set_rows(self.proc_table, rows)
        if selected_pid is not None:
            select_row_by_data(self.proc_table, selected_pid, 0)
        self._apply_proc_filter()
        self.proc_status.setText(
            f"Процессов: {len(self._procs)} · обновлено {datetime.now():%H:%M:%S}"
        )
        self._update_proc_buttons()

    def _apply_proc_filter(self):
        filter_table(self.proc_table, self.search.text(), [0, 1, 4, 7])

    def _selected_proc(self) -> dict | None:
        data = selected_data(self.proc_table)
        return data if isinstance(data, dict) else None

    def _proc_selection_changed(self):
        self._update_proc_buttons()

    def _update_proc_buttons(self):
        proc = self._selected_proc()
        alive = proc is not None and not self._loading
        for b in (self.kill_btn, self.freeze_btn, self.critical_btn, self.priority_btn, self.priority_combo):
            b.setEnabled(alive)
        if proc is None:
            self.freeze_btn.setText("Заморозить")
            self.critical_btn.setText("Сделать критическим")
            return
        self.freeze_btn.setText("Разморозить" if proc.get("suspended") else "Заморозить")
        self.critical_btn.setText("Снять критичность" if proc.get("critical") else "Сделать критическим")
        try:
            idx = self.priority_combo.findData(psutil.Process(proc["pid"]).nice())
            if idx >= 0:
                self.priority_combo.setCurrentIndex(idx)
        except Exception:
            pass

    def _run_proc_action(self, fn, title: str):
        def done(result):
            ok, msg = result
            self.notify(msg if ok else f"{title}: {msg}", "ok" if ok else "bad")
            self._refresh_processes()

        self.run(fn, on_done=done, on_finished=self._update_proc_buttons)
        self._update_proc_buttons()

    def _kill_selected(self):
        proc = self._selected_proc()
        if not proc or self._loading:
            return
        detail = ""
        if proc.get("critical"):
            detail = ("ВНИМАНИЕ: процесс помечен как критический. Его завершение приведёт к синему экрану "
                      "смерти (BSOD) и немедленной перезагрузке!")
        text = f"Завершить процесс «{proc['name']}» (PID {proc['pid']})?"
        if self.main.config.get("confirm_actions", True):
            if not confirm(self, "Завершение процесса", text, "Завершить", danger=True, detail=detail):
                return
        pid = proc["pid"]
        self._run_proc_action(lambda: taskmanager.terminate_process(pid), "Завершение процесса")

    def _kill_tree_selected(self):
        proc = self._selected_proc()
        if not proc or self._loading:
            return
        detail = "Будут завершены процесс и все его дочерние процессы."
        if proc.get("critical"):
            detail += " ВНИМАНИЕ: процесс критический — возможен BSOD!"
        if self.main.config.get("confirm_actions", True):
            if not confirm(self, "Завершение дерева процессов",
                           f"Завершить «{proc['name']}» (PID {proc['pid']}) и все дочерние процессы?",
                           "Завершить дерево", danger=True, detail=detail):
                return
        pid = proc["pid"]
        self._run_proc_action(lambda: taskmanager.terminate_tree(pid), "Завершение дерева")

    def _toggle_freeze(self):
        proc = self._selected_proc()
        if not proc or self._loading:
            return
        pid = proc["pid"]
        if proc.get("suspended"):
            self._run_proc_action(lambda: taskmanager.resume_process(pid), "Разморозка")
        else:
            self._run_proc_action(lambda: taskmanager.suspend_process(pid), "Заморозка")

    def _toggle_critical(self):
        proc = self._selected_proc()
        if not proc or self._loading:
            return
        pid = proc["pid"]
        make_critical = not bool(proc.get("critical"))
        if make_critical and self.main.config.get("confirm_actions", True):
            if not confirm(
                self, "Критический процесс",
                f"Сделать процесс «{proc['name']}» (PID {pid}) критическим?",
                "Сделать критическим", danger=True,
                detail="При попытке завершения критического процесса Windows покажет синий экран (BSOD) "
                       "и перезагрузится. Используйте только для защиты важных процессов.",
            ):
                return
        self._run_proc_action(lambda: taskmanager.set_critical(pid, make_critical), "Критичность процесса")

    def _apply_priority(self):
        proc = self._selected_proc()
        if not proc or self._loading:
            return
        pid = proc["pid"]
        nice = self.priority_combo.currentData()
        self._run_proc_action(lambda: taskmanager.set_priority(pid, nice), "Приоритет процесса")

    def _show_properties(self):
        proc = self._selected_proc()
        if proc and proc.get("exe"):
            if not winapi.show_file_properties(proc["exe"]):
                self.notify("Не удалось открыть свойства файла", "bad")

    def _open_location(self):
        proc = self._selected_proc()
        if not proc:
            return
        if proc.get("exe"):
            try:
                winapi.open_file_location(proc["exe"])
            except Exception as exc:
                self.notify(f"Не удалось открыть папку: {exc}", "bad")
        else:
            info(self, "Расположение недоступно", f"Путь к файлу процесса «{proc['name']}» недоступен (нет прав или процесс завершён).")

    def _proc_menu(self, pos):
        proc = self._selected_proc()
        if not proc:
            return
        menu = QMenu(self)
        a_kill = QAction("Завершить процесс", menu)
        a_kill.triggered.connect(self._kill_selected)
        menu.addAction(a_kill)
        a_tree = QAction("Завершить дерево процессов", menu)
        a_tree.triggered.connect(self._kill_tree_selected)
        menu.addAction(a_tree)
        menu.addSeparator()
        a_freeze = QAction("Разморозить" if proc.get("suspended") else "Заморозить", menu)
        a_freeze.triggered.connect(self._toggle_freeze)
        menu.addAction(a_freeze)
        a_crit = QAction("Снять критичность" if proc.get("critical") else "Сделать критическим", menu)
        a_crit.triggered.connect(self._toggle_critical)
        menu.addAction(a_crit)
        menu.addSeparator()
        a_loc = QAction("Открыть расположение файла", menu)
        a_loc.triggered.connect(self._open_location)
        menu.addAction(a_loc)
        a_props = QAction("Свойства файла", menu)
        a_props.triggered.connect(self._show_properties)
        menu.addAction(a_props)
        a_copy = QAction("Копировать PID", menu)
        a_copy.triggered.connect(lambda: self._copy_text(str(proc["pid"])))
        menu.addAction(a_copy)
        menu.exec(self.proc_table.viewport().mapToGlobal(pos))

    def _copy_text(self, text: str):
        from PySide6.QtWidgets import QApplication

        QApplication.clipboard().setText(text)
        self.notify("Скопировано в буфер обмена", "ok")

    # ==================================================================
    # Services
    # ==================================================================
    def _load_services(self):
        if self._loading:
            return
        self.svc_refresh_btn.setEnabled(False)
        if not self._services:
            self.svc_status.setText("Загрузка списка служб…")

        def done(services):
            self._services = services
            self._render_services()

        def finish():
            self.svc_refresh_btn.setEnabled(True)
            self._svc_selection_changed()

        self.run(taskmanager.list_services, on_done=done, on_finished=finish,
                 on_error=lambda msg: self.svc_status.setText(f"Ошибка: {msg[:80]}"))

    def _render_services(self):
        selected = selected_data(self.svc_table)
        selected_name = selected.get("name") if isinstance(selected, dict) else None
        rows = []
        for svc in self._services:
            status = svc.get("status", "")
            if status == "running":
                st_color, st_text = COLOR_OK, "Работает"
            elif status == "stopped":
                st_color, st_text = COLOR_MUTED, "Остановлена"
            else:
                st_color, st_text = COLOR_WARN, svc.get("status_ru", status)
            rows.append(
                [
                    cell(svc["name"], COLOR_MUTED, data=svc),
                    cell(svc["display_name"] or svc["name"], "#ffffff", bold=True),
                    cell(st_text, st_color),
                    cell(svc.get("start_type_ru", ""), COLOR_MUTED),
                    cell(svc.get("username") or "—", COLOR_MUTED),
                    cell(svc.get("binpath") or "", COLOR_MUTED, tooltip=svc.get("binpath") or ""),
                ]
            )
        set_rows(self.svc_table, rows)
        if selected_name:
            select_row_by_data(self.svc_table, selected_name, 0)
        self._apply_svc_filter()
        self.svc_status.setText(f"Служб: {len(self._services)}")
        self._svc_selection_changed()

    def _apply_svc_filter(self):
        filter_table(self.svc_table, self.svc_search.text(), [0, 1, 5])
        running_only = self.svc_running_only.isChecked()
        if running_only:
            for r in range(self.svc_table.rowCount()):
                item = self.svc_table.item(r, 0)
                svc = item.data(Qt.UserRole) if item else None
                if svc and svc.get("status") != "running":
                    self.svc_table.setRowHidden(r, True)

    def _selected_service(self) -> dict | None:
        data = selected_data(self.svc_table)
        return data if isinstance(data, dict) else None

    def _svc_selection_changed(self):
        svc = self._selected_service()
        alive = svc is not None and not self._loading
        for b in (self.svc_start_btn, self.svc_stop_btn, self.svc_restart_btn, self.svc_delete_btn):
            b.setEnabled(alive)

    def _service_action(self, action: str):
        svc = self._selected_service()
        if not svc or self._loading:
            return
        name = svc["name"]
        display = svc.get("display_name") or name
        confirm_needed = action in ("stop", "restart", "delete")
        if action == "delete":
            if not self.main.config.get("confirm_actions", True):
                pass
            elif not confirm(
                self, "Удаление службы",
                f"Удалить службу «{display}» ({name})?",
                "Удалить службу", danger=True,
                detail="Служба будет остановлена и удалена из системы. Это может нарушить работу программ и Windows. "
                       "Отменить удаление без переустановки компонента невозможно.",
            ):
                return
        elif confirm_needed and self.main.config.get("confirm_actions", True):
            labels = {"stop": ("Остановка службы", "Остановить", f"Остановить службу «{display}» ({name})?",
                               "Зависимые службы также могут быть остановлены."),
                      "restart": ("Перезапуск службы", "Перезапустить", f"Перезапустить службу «{display}» ({name})?",
                                  "Служба и зависимые от неё компоненты будут временно недоступны.")}
            title, ok_text, text, detail = labels[action]
            if not confirm(self, title, text, ok_text, danger=False, detail=detail):
                return
        self.svc_refresh_btn.setEnabled(False)

        def done(result):
            ok, msg = result
            self.notify(f"{display}: {msg}" if ok else f"{display}: ошибка — {msg}", "ok" if ok else "bad")
            self._pending_svc_reload = True

        self.run(lambda: taskmanager.service_action(name, action), on_done=done,
                 on_error=lambda msg: self.notify(f"Ошибка: {msg}", "bad"),
                 on_finished=self._finish_svc_action)
        self._svc_selection_changed()

    def _finish_svc_action(self):
        self._svc_selection_changed()
        if self._pending_svc_reload:
            self._pending_svc_reload = False
            self._load_services()

    def _svc_menu(self, pos):
        svc = self._selected_service()
        if not svc:
            return
        menu = QMenu(self)
        for label, action in (("Запустить", "start"), ("Остановить", "stop"), ("Перезапустить", "restart")):
            act = QAction(label, menu)
            act.triggered.connect(lambda _checked=False, a=action: self._service_action(a))
            menu.addAction(act)
        menu.addSeparator()
        a_copy = QAction("Копировать имя службы", menu)
        a_copy.triggered.connect(lambda: self._copy_text(svc["name"]))
        menu.addAction(a_copy)
        a_path = QAction("Копировать путь", menu)
        a_path.triggered.connect(lambda: self._copy_text(svc.get("binpath") or ""))
        menu.addAction(a_path)
        menu.exec(self.svc_table.viewport().mapToGlobal(pos))

    # ==================================================================
    # Lifecycle
    # ==================================================================
    def _tick(self):
        if not self.isVisible():
            return
        if self.tabs.currentIndex() == 0 and self.auto_chk.isChecked():
            self._refresh_processes()

    def _on_tab_changed(self, index: int):
        if index == 1 and not self._services and not self._loading:
            self._load_services()
        self._update_proc_buttons()

    def on_show(self):
        if self._loaded:
            return
        self._loaded = True
        self.tabs.currentChanged.connect(self._on_tab_changed)
        self._refresh_processes()
        self._load_services()
        if not self.timer.isActive():
            self.timer.start()

    def showEvent(self, event):
        super().showEvent(event)
        if self._loaded and not self.timer.isActive():
            self.timer.start()

    def hideEvent(self, event):
        self.timer.stop()
        super().hideEvent(event)
