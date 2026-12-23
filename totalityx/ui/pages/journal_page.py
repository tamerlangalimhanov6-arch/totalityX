"""Action journal page."""
from __future__ import annotations

from PySide6.QtWidgets import QCheckBox, QHBoxLayout, QLabel

from ...core import logger, paths, winapi
from ..widgets import (
    COLOR_BAD, COLOR_MUTED, COLOR_OK, PageHeader, cell, confirm, filter_table, make_button, make_table,
    search_box, set_rows, table_card,
)
from .base import BasePage


class JournalPage(BasePage):
    title = "Журнал действий"

    def __init__(self, main):
        super().__init__(main)
        self._entries: list[dict] = []

        header = PageHeader(
            "Журнал действий",
            "История всех изменений, внесённых через totalityX: снятие ограничений, автозапуск, службы, очистка, hosts, ассоциации и MBR.",
        )
        self.refresh_btn = make_button("Обновить", "default")
        self.refresh_btn.clicked.connect(self._load)
        header.actions.addWidget(self.refresh_btn)
        self.folder_btn = make_button("Открыть папку логов", "ghost")
        self.folder_btn.clicked.connect(self._open_folder)
        header.actions.addWidget(self.folder_btn)
        self.clear_btn = make_button("Очистить журнал", "danger")
        self.clear_btn.clicked.connect(self._clear)
        header.actions.addWidget(self.clear_btn)
        self.lay.addWidget(header)

        bar = QHBoxLayout()
        bar.setSpacing(8)
        self.search = search_box("Поиск по действию или подробностям…")
        self.search.textChanged.connect(self._apply_filter)
        bar.addWidget(self.search)
        self.errors_only = QCheckBox("Только ошибки")
        self.errors_only.toggled.connect(self._apply_filter)
        bar.addWidget(self.errors_only)
        bar.addStretch(1)
        self.status = QLabel("")
        self.status.setObjectName("dim")
        bar.addWidget(self.status)
        self.lay.addLayout(bar)

        self.table = make_table(
            ["Время", "Действие", "Подробности", "Результат", "Админ"],
            stretch_col=2, widths={0: 155, 1: 250, 3: 95, 4: 70}, min_height=380,
        )
        self.lay.addWidget(table_card(self.table), 1)

    # ------------------------------------------------------------------
    def _load(self):
        try:
            self._entries = logger.read_actions(limit=2000)
        except Exception as exc:
            self._entries = []
            self.notify(f"Не удалось прочитать журнал: {exc}", "bad")
        rows = []
        for entry in self._entries:
            ok = bool(entry.get("ok", True))
            rows.append(
                [
                    cell(entry.get("time", ""), COLOR_MUTED, data=entry),
                    cell(entry.get("action", ""), "#ffffff", bold=True),
                    cell(entry.get("details", "") or "—", COLOR_MUTED, tooltip=entry.get("details", "")),
                    cell("Успешно" if ok else "Ошибка", COLOR_OK if ok else COLOR_BAD),
                    cell("Да" if entry.get("admin") else "Нет", COLOR_MUTED),
                ]
            )
        set_rows(self.table, rows)
        self._apply_filter()
        self.status.setText(f"Записей: {len(self._entries)}")
        self._loaded = True

    def _apply_filter(self):
        filter_table(self.table, self.search.text(), [1, 2])
        if self.errors_only.isChecked():
            from PySide6.QtCore import Qt

            for r in range(self.table.rowCount()):
                item = self.table.item(r, 0)
                entry = item.data(Qt.UserRole) if item else None
                if not entry or entry.get("ok", True):
                    self.table.setRowHidden(r, True)

    def _clear(self):
        if not self._entries:
            return
        if self.main.config.get("confirm_actions", True):
            if not confirm(self, "Очистка журнала", "Удалить все записи журнала действий?",
                           "Очистить журнал", danger=True,
                           detail="Файл actions.log будет очищен. Это не повлияет на резервные копии и настройки."):
                return
        logger.clear_actions()
        logger.log_action("Очистка журнала", "журнал действий очищен вручную")
        self._load()
        self.notify("Журнал очищен", "ok")

    def _open_folder(self):
        try:
            winapi.open_folder(paths.logs_dir())
        except Exception as exc:
            self.notify(f"Не удалось открыть папку: {exc}", "bad")

    def on_show(self):
        self._load()
