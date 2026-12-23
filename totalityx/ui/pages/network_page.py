"""Network page: hosts file editor, DNS settings and active connections."""
from __future__ import annotations

import ipaddress
import re

from PySide6.QtCore import Qt
from PySide6.QtGui import QAction
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QDialog, QHBoxLayout, QLabel, QLineEdit, QMenu, QTabWidget, QVBoxLayout, QWidget,
)

from ...core import network, winapi
from ..widgets import (
    COLOR_BAD, COLOR_MUTED, COLOR_OK, COLOR_WARN, PageHeader, cell, confirm, field, filter_table, info,
    make_button, make_table, run_task, search_box, select_row_by_data, selected_data, set_rows, table_card,
)
from .base import BasePage


class AddHostDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Новая запись hosts")
        self.setMinimumWidth(500)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 20, 22, 20)
        lay.setSpacing(14)
        head = QLabel("Добавить запись в hosts")
        head.setObjectName("pageTitle")
        lay.addWidget(head)
        self.ip_edit = QLineEdit()
        self.ip_edit.setPlaceholderText("Например: 127.0.0.1 или 0.0.0.0")
        lay.addWidget(field("IP-адрес", self.ip_edit))
        self.host_edit = QLineEdit()
        self.host_edit.setPlaceholderText("Например: example.com (несколько доменов — через пробел)")
        lay.addWidget(field("Домены", self.host_edit))
        self.error_label = QLabel("")
        self.error_label.setStyleSheet("color: #f87171;")
        lay.addWidget(self.error_label)
        btns = QHBoxLayout()
        btns.addStretch(1)
        cancel = make_button("Отмена", "ghost")
        cancel.clicked.connect(self.reject)
        ok = make_button("Добавить", "primary")
        ok.clicked.connect(self._accept)
        btns.addWidget(cancel)
        btns.addWidget(ok)
        lay.addLayout(btns)

    def _accept(self):
        ip = self.ip_edit.text().strip()
        hosts = [h for h in re.split(r"[\s,;]+", self.host_edit.text().strip()) if h]
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            self.error_label.setText("Некорректный IP-адрес.")
            return
        if not hosts:
            self.error_label.setText("Укажите хотя бы один домен.")
            return
        for host in hosts:
            if not re.match(r"^[A-Za-z0-9_]([A-Za-z0-9_\-\.]*[A-Za-z0-9_])?$", host):
                self.error_label.setText(f"Некорректное имя домена: {host}")
                return
        self._result = (ip, hosts)
        self.accept()

    def result_value(self) -> tuple[str, list[str]]:
        return getattr(self, "_result", ("", []))


class NetworkPage(BasePage):
    title = "Сеть и hosts"

    def __init__(self, main):
        super().__init__(main)
        self._lines: list[str] = []
        self._entries: list[dict] = []
        self._dirty = False
        self._dns_rows: list[dict] = []
        self._conns: list[dict] = []
        self._conns_loaded = False
        self._dns_loaded = False
        self._dns_busy = False
        self._conns_busy = False
        self._save_busy = False
        self._pending_dns_reload = False

        header = PageHeader(
            "Сеть и hosts",
            "Редактирование файла hosts, управление DNS-серверами, сброс кэша DNS и просмотр активных сетевых подключений.",
        )
        self.lay.addWidget(header)

        self.tabs = QTabWidget()
        self.lay.addWidget(self.tabs, 1)

        # ============================ hosts tab ============================
        hosts_tab = QWidget()
        h = QVBoxLayout(hosts_tab)
        h.setContentsMargins(0, 12, 0, 0)
        h.setSpacing(10)

        info_banner = QLabel(
            "Файл hosts сопоставляет доменные имена IP-адресам. Вредоносные программы часто прописывают сюда "
            "блокировку сайтов Microsoft и антивирусов. Перед сохранением автоматически создаётся резервная копия; "
            "для записи нужны права администратора."
        )
        info_banner.setObjectName("infoBanner")
        info_banner.setWordWrap(True)
        h.addWidget(info_banner)

        hbar = QHBoxLayout()
        hbar.setSpacing(8)
        self.hosts_search = search_box("Поиск по IP или домену…")
        self.hosts_search.textChanged.connect(self._filter_hosts)
        hbar.addWidget(self.hosts_search)
        self.hosts_status = QLabel("")
        self.hosts_status.setObjectName("dim")
        hbar.addWidget(self.hosts_status)
        hbar.addStretch(1)
        self.hosts_refresh_btn = make_button("Обновить", "ghost")
        self.hosts_refresh_btn.clicked.connect(lambda: self._load_hosts(confirm_discard=True))
        hbar.addWidget(self.hosts_refresh_btn)
        h.addLayout(hbar)

        hactions = QHBoxLayout()
        hactions.setSpacing(8)
        self.add_host_btn = make_button("Добавить запись", "primary")
        self.add_host_btn.clicked.connect(self._add_host)
        self.toggle_host_btn = make_button("Вкл/выкл", "default")
        self.toggle_host_btn.clicked.connect(self._toggle_host)
        self.remove_host_btn = make_button("Удалить", "danger")
        self.remove_host_btn.clicked.connect(self._remove_host)
        self.susp_hosts_btn = make_button("Отключить подозрительные", "default")
        self.susp_hosts_btn.clicked.connect(self._disable_suspicious)
        self.save_hosts_btn = make_button("Сохранить изменения", "success")
        self.save_hosts_btn.clicked.connect(self._save_hosts)
        self.notepad_btn = make_button("Открыть в Блокноте", "ghost")
        self.notepad_btn.clicked.connect(network.open_hosts_in_notepad)
        for b in (self.add_host_btn, self.toggle_host_btn, self.remove_host_btn, self.susp_hosts_btn,
                  self.save_hosts_btn, self.notepad_btn):
            hactions.addWidget(b)
        hactions.addStretch(1)
        h.addLayout(hactions)

        self.hosts_table = make_table(
            ["Статус", "IP-адрес", "Домены", "Риск", "Строка"],
            stretch_col=2, widths={0: 108, 1: 140, 3: 115, 4: 220}, min_height=340,
        )
        self.hosts_table.itemSelectionChanged.connect(self._hosts_selection_changed)
        self.hosts_table.customContextMenuRequested.connect(self._hosts_menu)
        h.addWidget(table_card(self.hosts_table), 1)
        self.tabs.addTab(hosts_tab, "Файл hosts")

        # ============================ network tab ============================
        net_tab = QWidget()
        n = QVBoxLayout(net_tab)
        n.setContentsMargins(0, 12, 0, 0)
        n.setSpacing(10)

        dns_head = QHBoxLayout()
        dns_head.setSpacing(8)
        dns_title = QLabel("DNS-серверы сетевых адаптеров")
        dns_title.setObjectName("cardTitle")
        dns_head.addWidget(dns_title)
        dns_head.addStretch(1)
        self.dns_status = QLabel("")
        self.dns_status.setObjectName("dim")
        dns_head.addWidget(self.dns_status)
        self.flush_btn = make_button("Сбросить кэш DNS", "ghost")
        self.flush_btn.clicked.connect(self._flush_dns)
        dns_head.addWidget(self.flush_btn)
        self.dns_refresh_btn = make_button("Обновить", "ghost")
        self.dns_refresh_btn.clicked.connect(self._load_dns)
        dns_head.addWidget(self.dns_refresh_btn)
        n.addLayout(dns_head)

        dns_actions = QHBoxLayout()
        dns_actions.setSpacing(8)
        self.set_dns_btn = make_button("Задать DNS…", "primary")
        self.set_dns_btn.clicked.connect(self._set_dns)
        self.reset_dns_btn = make_button("Автоматически (DHCP)", "default")
        self.reset_dns_btn.clicked.connect(self._reset_dns)
        dns_actions.addWidget(self.set_dns_btn)
        dns_actions.addWidget(self.reset_dns_btn)
        dns_actions.addStretch(1)
        n.addLayout(dns_actions)

        self.dns_table = make_table(
            ["Адаптер", "Описание", "Состояние", "DNS-серверы"],
            stretch_col=3, widths={0: 170, 1: 260, 2: 110}, min_height=150,
        )
        self.dns_table.itemSelectionChanged.connect(self._dns_selection_changed)
        n.addWidget(table_card(self.dns_table), 1)

        conn_head = QHBoxLayout()
        conn_head.setSpacing(8)
        conn_title = QLabel("Активные сетевые подключения")
        conn_title.setObjectName("cardTitle")
        conn_head.addWidget(conn_title)
        conn_head.addStretch(1)
        self.conns_status = QLabel("")
        self.conns_status.setObjectName("dim")
        conn_head.addWidget(self.conns_status)
        self.conns_refresh_btn = make_button("Обновить", "ghost")
        self.conns_refresh_btn.clicked.connect(self._load_conns)
        conn_head.addWidget(self.conns_refresh_btn)
        n.addLayout(conn_head)

        cbar = QHBoxLayout()
        cbar.setSpacing(8)
        self.conns_search = search_box("Поиск по процессу, адресу, состоянию…")
        self.conns_search.textChanged.connect(lambda: filter_table(self.conn_table, self.conns_search.text(), [0, 1, 3, 4, 5]))
        cbar.addWidget(self.conns_search)
        self.conns_listen_only = QCheckBox("Только прослушиваемые (LISTEN)")
        self.conns_listen_only.toggled.connect(self._apply_conns_filter)
        cbar.addWidget(self.conns_listen_only)
        cbar.addStretch(1)
        n.addLayout(cbar)

        self.conn_table = make_table(
            ["Процесс", "PID", "Протокол", "Локальный адрес", "Удалённый адрес", "Состояние"],
            stretch_col=4, widths={0: 160, 1: 70, 2: 85, 3: 200, 5: 120}, min_height=240,
        )
        self.conn_table.customContextMenuRequested.connect(self._conns_menu)
        n.addWidget(table_card(self.conn_table), 2)

        self.tabs.addTab(net_tab, "DNS и подключения")
        self._hosts_selection_changed()
        self._dns_selection_changed()

    # ==================================================================
    # Hosts
    # ==================================================================
    def _load_hosts(self, confirm_discard: bool = False):
        if confirm_discard and self._dirty and self.main.config.get("confirm_actions", True):
            if not confirm(self, "Несохранённые изменения", "Отменить несохранённые изменения файла hosts?",
                           "Отменить изменения", danger=True):
                return
        try:
            text = network.read_hosts()
        except Exception as exc:
            self.hosts_status.setText(f"Ошибка чтения: {exc}")
            self.notify(f"Не удалось прочитать hosts: {exc}", "bad")
            return
        self._lines = network.lines_from_text(text)
        self._dirty = False
        self._render_hosts()

    def _render_hosts(self):
        sel_entry = None
        data = selected_data(self.hosts_table)
        if isinstance(data, dict):
            sel_entry = (data["ip"], " ".join(data["hostnames"]))
        self._entries = network.parse_hosts("\n".join(self._lines))
        rows = []
        for entry in self._entries:
            status_text = "Включена" if entry["enabled"] else "Отключена"
            status_color = COLOR_OK if entry["enabled"] else COLOR_MUTED
            risk_text = "Подозрительно" if entry["suspicious"] else "—"
            risk_color = COLOR_BAD if entry["suspicious"] else COLOR_MUTED
            rows.append(
                [
                    cell(status_text, status_color, data=entry),
                    cell(entry["ip"], None, data=entry),
                    cell(" ".join(entry["hostnames"]), "#ffffff", tooltip=" ".join(entry["hostnames"])),
                    cell(risk_text, risk_color, bold=entry["suspicious"]),
                    cell(entry["raw"].strip(), COLOR_MUTED, tooltip=entry["raw"].strip()),
                ]
            )
        set_rows(self.hosts_table, rows)
        if sel_entry:
            for r, entry in enumerate(self._entries):
                if (entry["ip"], " ".join(entry["hostnames"])) == sel_entry:
                    self.hosts_table.selectRow(r)
                    break
        self._filter_hosts()
        total = len(self._entries)
        bad = sum(1 for e in self._entries if e["suspicious"])
        status = f"Записей: {total} · активных: {sum(1 for e in self._entries if e['enabled'])}"
        if bad:
            status += f" · подозрительных: {bad}"
        if self._dirty:
            status += " · есть несохранённые изменения"
        self.hosts_status.setText(status)
        self.hosts_status.setStyleSheet("color: #fbbf24;" if self._dirty else "")
        self.save_hosts_btn.setEnabled(self._dirty)
        self._hosts_selection_changed()

    def _filter_hosts(self):
        filter_table(self.hosts_table, self.hosts_search.text(), [1, 2, 4])

    def _selected_entry(self) -> dict | None:
        data = selected_data(self.hosts_table)
        return data if isinstance(data, dict) else None

    def _hosts_selection_changed(self):
        entry = self._selected_entry()
        self.toggle_host_btn.setEnabled(entry is not None)
        self.remove_host_btn.setEnabled(entry is not None)
        if entry is not None:
            self.toggle_host_btn.setText("Отключить" if entry["enabled"] else "Включить")
        else:
            self.toggle_host_btn.setText("Вкл/выкл")
        self.susp_hosts_btn.setEnabled(any(e["suspicious"] for e in self._entries))

    def _mark_dirty(self):
        self._dirty = True
        self._render_hosts()

    def _add_host(self):
        dlg = AddHostDialog(self)
        if dlg.exec() != QDialog.Accepted:
            return
        ip, hosts = dlg.result_value()
        for host in hosts:
            network.add_entry(self._lines, ip, host)
        self._mark_dirty()
        self.notify(f"Добавлено записей: {len(hosts)}. Не забудьте сохранить файл.", "ok")

    def _toggle_host(self):
        entry = self._selected_entry()
        if not entry:
            return
        network.toggle_line(self._lines, entry["line"])
        self._mark_dirty()

    def _remove_host(self):
        entry = self._selected_entry()
        if not entry:
            return
        if self.main.config.get("confirm_actions", True):
            if not confirm(self, "Удаление записи hosts",
                           f"Удалить запись «{entry['ip']} {' '.join(entry['hostnames'])}»?",
                           "Удалить", danger=True,
                           detail="Изменение вступит в силу только после нажатия «Сохранить изменения»."):
                return
        network.remove_line(self._lines, entry["line"])
        self._mark_dirty()

    def _disable_suspicious(self):
        suspicious = [e for e in self._entries if e["suspicious"]]
        if not suspicious:
            return
        if self.main.config.get("confirm_actions", True):
            if not confirm(self, "Отключение подозрительных записей",
                           f"Отключить подозрительные записи hosts ({len(suspicious)} шт.)?",
                           "Отключить", danger=False,
                           detail="Записи будут закомментированы. Для применения нажмите «Сохранить изменения»."):
                return
        for entry in suspicious:
            network.toggle_line(self._lines, entry["line"])
        self._mark_dirty()

    def _save_hosts(self):
        if not self._dirty or self._save_busy:
            return
        lines = list(self._lines)
        self._save_busy = True
        self.save_hosts_btn.setEnabled(False)
        self.hosts_status.setText("Сохранение файла hosts…")
        run_task(self, lambda: network.save_hosts(lines), on_done=self._save_done, on_finished=self._save_finish)

    def _save_done(self, result):
        ok, msg = result
        if ok:
            self.notify(msg, "ok")
            self._load_hosts()
        else:
            self.notify(msg, "bad")

    def _save_finish(self):
        # run_task has no explicit on_error here, so failures surface via the default error box
        self._save_busy = False
        self.save_hosts_btn.setEnabled(self._dirty)
        self._hosts_selection_changed()

    def _hosts_menu(self, pos):
        entry = self._selected_entry()
        if not entry:
            return
        menu = QMenu(self)
        menu.addAction("Включить" if not entry["enabled"] else "Отключить", self._toggle_host)
        menu.addAction("Удалить запись", self._remove_host)
        menu.addSeparator()
        menu.addAction("Копировать строку", lambda: QApplication.clipboard().setText(entry["raw"].strip()))
        menu.exec(self.hosts_table.viewport().mapToGlobal(pos))

    # ==================================================================
    # DNS
    # ==================================================================
    def _load_dns(self):
        if self._dns_busy:
            return
        self._dns_busy = True
        self.dns_refresh_btn.setEnabled(False)
        self.dns_status.setText("Загрузка…")
        run_task(self, network.list_dns, on_done=self._dns_done, on_error=self._dns_error,
                 on_finished=self._dns_finish)
        self._dns_selection_changed()

    def _dns_done(self, rows: list[dict]):
        self._dns_rows = rows
        self._dns_loaded = True
        sel = selected_data(self.dns_table)
        sel_alias = sel.get("alias") if isinstance(sel, dict) else None
        table_rows = []
        for row in rows:
            status = row.get("status") or "—"
            up = status.lower() == "up"
            table_rows.append(
                [
                    cell(row["alias"], "#ffffff", data=row, bold=True),
                    cell(row.get("description") or "—", COLOR_MUTED, tooltip=row.get("description") or ""),
                    cell("Подключён" if up else status, COLOR_OK if up else COLOR_MUTED),
                    cell(row["servers_text"], None if row["servers"] else COLOR_WARN),
                ]
            )
        set_rows(self.dns_table, table_rows)
        if sel_alias:
            for r, row in enumerate(rows):
                if row["alias"] == sel_alias:
                    self.dns_table.selectRow(r)
                    break
        self.dns_status.setText(f"Адаптеров: {len(rows)}")
        self._dns_selection_changed()

    def _dns_error(self, msg: str):
        self.dns_status.setText(f"Ошибка: {msg[:80]}")
        self.notify(f"Не удалось получить DNS: {msg}", "bad")

    def _dns_finish(self):
        self._dns_busy = False
        self.dns_refresh_btn.setEnabled(True)
        if self._pending_dns_reload:
            self._pending_dns_reload = False
            self._load_dns()
            return
        self._dns_selection_changed()

    def _dns_selection_changed(self):
        row = selected_data(self.dns_table)
        enabled = isinstance(row, dict) and not self._dns_busy
        self.set_dns_btn.setEnabled(enabled)
        self.reset_dns_btn.setEnabled(enabled)
        self.dns_refresh_btn.setEnabled(not self._dns_busy)
        self.flush_btn.setEnabled(not self._dns_busy)

    def _set_dns(self):
        row = selected_data(self.dns_table)
        if not isinstance(row, dict) or self._dns_busy:
            return
        dlg = _DnsDialog(self, row["alias"], ", ".join(row["servers"]))
        if dlg.exec() != QDialog.Accepted:
            return
        servers = [s for s in re.split(r"[\s,;]+", dlg.value()) if s]
        if not servers:
            info(self, "DNS не указаны", "Введите хотя бы один DNS-сервер.")
            return
        alias = row["alias"]
        self._dns_action(lambda: network.set_dns(alias, servers))

    def _dns_set_done(self, result):
        ok, msg = result
        self.notify(msg, "ok" if ok else "bad")
        if ok:
            self._pending_dns_reload = True

    def _reset_dns(self):
        row = selected_data(self.dns_table)
        if not isinstance(row, dict) or self._dns_busy:
            return
        alias = row["alias"]
        if self.main.config.get("confirm_actions", True):
            if not confirm(self, "Сброс DNS", f"Назначить DNS для «{alias}» автоматически (DHCP)?", "Сбросить"):
                return
        self._dns_action(lambda: network.reset_dns(alias))

    def _dns_action(self, fn):
        if self._dns_busy:
            return
        self._dns_busy = True
        self.dns_status.setText("Применение настроек DNS…")
        run_task(self, fn, on_done=self._dns_set_done, on_finished=self._dns_finish,
                 on_error=lambda m: self.notify(f"Ошибка: {m}", "bad"))
        self._dns_selection_changed()

    def _flush_dns(self):
        if self._dns_busy:
            return
        self._dns_busy = True
        self.dns_status.setText("Сброс кэша DNS…")
        run_task(self, network.flush_dns, on_done=lambda r: self.notify(r[1], "ok" if r[0] else "bad"),
                 on_finished=self._dns_finish)
        self._dns_selection_changed()

    # ==================================================================
    # Connections
    # ==================================================================
    def _load_conns(self):
        if self._conns_busy:
            return
        self._conns_busy = True
        self.conns_refresh_btn.setEnabled(False)
        self.conns_status.setText("Загрузка…")
        run_task(self, network.list_connections, on_done=self._conns_done, on_error=self._conns_error,
                 on_finished=self._conns_finish)

    def _conns_done(self, rows: list[dict]):
        self._conns = rows
        self._conns_loaded = True
        table_rows = []
        for c in rows:
            proc_text = c.get("process") or ("Система" if c["pid"] in (0, 4) else "—")
            status_color = COLOR_OK if c["status"] == "Установлено" else (
                COLOR_WARN if c["status"] == "Прослушивание" else COLOR_MUTED)
            table_rows.append(
                [
                    cell(proc_text, "#ffffff", data=c, bold=True),
                    cell(c["pid"], COLOR_MUTED),
                    cell(c["proto"], COLOR_MUTED),
                    cell(c["local"], None),
                    cell(c["remote"], None if c["remote"] != "*" else COLOR_MUTED),
                    cell(c["status"], status_color),
                ]
            )
        set_rows(self.conn_table, table_rows)
        filter_table(self.conn_table, self.conns_search.text(), [0, 1, 3, 4, 5])
        self._apply_conns_filter()
        listening = sum(1 for c in rows if c["raw_status"] == "LISTEN")
        self.conns_status.setText(f"Подключений: {len(rows)} · прослушиваемых: {listening}")

    def _conns_error(self, msg: str):
        self.conns_status.setText(f"Ошибка: {msg[:80]}")

    def _conns_finish(self):
        self._conns_busy = False
        self.conns_refresh_btn.setEnabled(True)

    def _apply_conns_filter(self):
        filter_table(self.conn_table, self.conns_search.text(), [0, 1, 3, 4, 5])
        if self.conns_listen_only.isChecked():
            for r in range(self.conn_table.rowCount()):
                item = self.conn_table.item(r, 0)
                c = item.data(Qt.UserRole) if item else None
                if not c or c.get("raw_status") != "LISTEN":
                    self.conn_table.setRowHidden(r, True)

    def _conns_menu(self, pos):
        row = self.conn_table.currentRow()
        if row < 0:
            return
        item = self.conn_table.item(row, 0)
        c = item.data(Qt.UserRole) if item else None
        if not isinstance(c, dict):
            return
        menu = QMenu(self)
        menu.addAction("Копировать удалённый адрес", lambda: QApplication.clipboard().setText(c["remote"]))
        menu.addAction("Копировать локальный адрес", lambda: QApplication.clipboard().setText(c["local"]))
        if c.get("pid"):
            from ...core import taskmanager

            menu.addSeparator()
            menu.addAction("Завершить процесс", lambda: self._kill_conn_proc(c))
        menu.exec(self.conn_table.viewport().mapToGlobal(pos))

    def _kill_conn_proc(self, c: dict):
        pid = c.get("pid")
        name = c.get("process") or f"PID {pid}"
        if not pid:
            return
        if self.main.config.get("confirm_actions", True):
            if not confirm(self, "Завершение процесса", f"Завершить процесс «{name}» (PID {pid})?", "Завершить",
                           danger=True, detail=f"Соединение: {c['local']} → {c['remote']}"):
                return
        from ...core import taskmanager

        ok, msg = taskmanager.terminate_process(pid)
        self.notify(msg if ok else f"Ошибка: {msg}", "ok" if ok else "bad")
        if ok:
            self._load_conns()

    # ==================================================================
    # Lifecycle
    # ==================================================================
    def _on_tab_changed(self, index: int):
        if index == 1:
            if not self._dns_loaded and not self._dns_busy:
                self._load_dns()
            if not self._conns_loaded and not self._conns_busy:
                self._load_conns()
        elif index == 0 and self._dirty and not self._save_busy:
            self.save_hosts_btn.setEnabled(True)

    def on_show(self):
        if self._loaded:
            return
        self._loaded = True
        self.tabs.currentChanged.connect(self._on_tab_changed)
        self._load_hosts()


class _DnsDialog(QDialog):
    def __init__(self, parent, alias: str, initial: str):
        super().__init__(parent)
        self.setWindowTitle("DNS-серверы")
        self.setMinimumWidth(520)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 20, 22, 20)
        lay.setSpacing(14)
        head = QLabel("Настроить DNS")
        head.setObjectName("pageTitle")
        lay.addWidget(head)
        sub = QLabel(f"Адаптер: {alias}. Укажите IP-адреса DNS-серверов через запятую или пробел. "
                     "Первый адрес будет основным. Требуются права администратора.")
        sub.setObjectName("muted")
        sub.setWordWrap(True)
        lay.addWidget(sub)
        self.edit = QLineEdit(initial)
        self.edit.setPlaceholderText("Например: 1.1.1.1, 8.8.8.8")
        lay.addWidget(field("DNS-серверы", self.edit, "Популярные: Cloudflare 1.1.1.1 / 1.0.0.1, Google 8.8.8.8 / 8.8.4.4, "
                                                           "Quad9 9.9.9.9"))
        btns = QHBoxLayout()
        btns.addStretch(1)
        cancel = make_button("Отмена", "ghost")
        cancel.clicked.connect(self.reject)
        ok = make_button("Применить", "primary")
        ok.clicked.connect(self.accept)
        btns.addWidget(cancel)
        btns.addWidget(ok)
        lay.addLayout(btns)

    def value(self) -> str:
        return self.edit.text().strip()
