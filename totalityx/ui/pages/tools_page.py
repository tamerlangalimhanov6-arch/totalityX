"""Tools page: built-in Windows utilities, run dialog and third-party software launcher."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QGridLayout, QHBoxLayout, QLabel, QLineEdit,
    QMenu, QVBoxLayout, QWidget,
)

from ...core import paths, tools, winapi
from ..widgets import (
    COLOR_BAD, COLOR_MUTED, COLOR_OK, Card, PageHeader, cell, confirm, field, info, make_button,
    make_table, run_task, search_box, select_row_by_data, selected_data, set_rows, table_card, filter_table,
)
from .base import BasePage


class ToolDialog(QDialog):
    def __init__(self, parent, title: str, item: dict | None = None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumWidth(600)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 20, 22, 20)
        lay.setSpacing(12)
        head = QLabel(title)
        head.setObjectName("pageTitle")
        lay.addWidget(head)
        sub = QLabel("Утилита появится в списке и будет запускаться из totalityX. Путь можно указать к exe, bat, cmd, lnk или msc.")
        sub.setObjectName("muted")
        sub.setWordWrap(True)
        lay.addWidget(sub)

        self.name_edit = QLineEdit((item or {}).get("name", ""))
        lay.addWidget(field("Название", self.name_edit))
        self.desc_edit = QLineEdit((item or {}).get("description", ""))
        lay.addWidget(field("Описание", self.desc_edit))

        path_row = QHBoxLayout()
        path_row.setSpacing(8)
        self.path_edit = QLineEdit((item or {}).get("path_raw") or (item or {}).get("path", ""))
        self.path_edit.setPlaceholderText(r"C:\Tools\utility.exe")
        path_row.addWidget(self.path_edit, 1)
        browse = make_button("Обзор…", "ghost")
        browse.clicked.connect(self._browse)
        path_row.addWidget(browse)
        path_wrap = QWidget()
        path_wrap.setLayout(path_row)
        path_row.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(field("Путь к файлу", path_wrap))

        self.args_edit = QLineEdit((item or {}).get("args", ""))
        self.args_edit.setPlaceholderText("Необязательные аргументы командной строки")
        lay.addWidget(field("Аргументы", self.args_edit))

        self.admin_chk = QCheckBox("Запускать от имени администратора")
        self.admin_chk.setChecked(bool((item or {}).get("run_as_admin")))
        lay.addWidget(self.admin_chk)

        self.error_label = QLabel("")
        self.error_label.setStyleSheet("color: #f87171;")
        lay.addWidget(self.error_label)

        btns = QHBoxLayout()
        btns.addStretch(1)
        cancel = make_button("Отмена", "ghost")
        cancel.clicked.connect(self.reject)
        ok = make_button("Сохранить", "primary")
        ok.clicked.connect(self._accept)
        btns.addWidget(cancel)
        btns.addWidget(ok)
        lay.addLayout(btns)

    def _browse(self):
        file, _ = QFileDialog.getOpenFileName(
            self, "Выберите программу или сценарий", "",
            "Программы (*.exe *.bat *.cmd *.lnk *.msc *.ps1);;Все файлы (*.*)",
        )
        if file:
            self.path_edit.setText(str(Path(file)))
            if not self.name_edit.text().strip():
                self.name_edit.setText(Path(file).stem)

    def _accept(self):
        if not self.name_edit.text().strip():
            self.error_label.setText("Укажите название утилиты.")
            return
        if not self.path_edit.text().strip():
            self.error_label.setText("Укажите путь к файлу.")
            return
        self.accept()

    def values(self) -> dict:
        return {
            "name": self.name_edit.text().strip(),
            "description": self.desc_edit.text().strip(),
            "path": self.path_edit.text().strip(),
            "args": self.args_edit.text().strip(),
            "run_as_admin": self.admin_chk.isChecked(),
        }


class ToolsPage(BasePage):
    title = "Утилиты"

    def __init__(self, main):
        super().__init__(main)
        self._items: list[dict] = []
        self._tool_buttons: list = []

        header = PageHeader(
            "Утилиты",
            "Быстрый запуск встроенных средств Windows, выполнение команд и собственный список сторонних программ.",
        )
        self.lay.addWidget(header)

        # ------------------------- run command -------------------------
        run_card = Card("Выполнить команду")
        run_row = QHBoxLayout()
        run_row.setSpacing(8)
        self.run_edit = QLineEdit()
        self.run_edit.setPlaceholderText("Введите команду, например: control /name Microsoft.WindowsUpdate  или  notepad.exe")
        self.run_edit.returnPressed.connect(self._run_command)
        run_row.addWidget(self.run_edit, 1)
        self.run_admin_chk = QCheckBox("От имени администратора")
        run_row.addWidget(self.run_admin_chk)
        self.run_btn = make_button("Выполнить", "primary")
        self.run_btn.clicked.connect(self._run_command)
        run_row.addWidget(self.run_btn)
        run_card.add_layout(run_row)
        self.lay.addWidget(run_card)

        # ------------------------- windows tools -------------------------
        tools_card = Card("Системные утилиты Windows")
        cat_row = QHBoxLayout()
        cat_row.setSpacing(8)
        cat_label = QLabel("Категория:")
        cat_label.setObjectName("muted")
        cat_row.addWidget(cat_label)
        self.cat_combo = QComboBox()
        self.cat_combo.setMinimumWidth(220)
        self.cat_combo.addItem("Все категории", None)
        seen = []
        for t in tools.WINDOWS_TOOLS:
            if t["category"] not in seen:
                seen.append(t["category"])
                self.cat_combo.addItem(t["category"], t["category"])
        self.cat_combo.currentIndexChanged.connect(self._build_grid)
        cat_row.addWidget(self.cat_combo)
        cat_row.addStretch(1)
        note = QLabel("Значок «admin» — утилита запрашивает права администратора")
        note.setObjectName("dim")
        cat_row.addWidget(note)
        tools_card.add_layout(cat_row)
        self.grid_host = QWidget()
        self.grid = QGridLayout(self.grid_host)
        self.grid.setContentsMargins(0, 4, 0, 0)
        self.grid.setHorizontalSpacing(10)
        self.grid.setVerticalSpacing(10)
        tools_card.add(self.grid_host)
        self.lay.addWidget(tools_card)

        # ------------------------- third-party -------------------------
        tp_card = Card("Сторонние утилиты")
        tp_sub = QLabel(
            "Список формируется из папки othersoftware: каждая подпапка содержит software.ini с полями "
            "Name, Description, Path, Args, RunAsAdmin. Можно добавлять и редактировать прямо здесь."
        )
        tp_sub.setObjectName("muted")
        tp_sub.setWordWrap(True)
        tp_card.add(tp_sub)
        tp_bar = QHBoxLayout()
        tp_bar.setSpacing(8)
        self.tp_search = search_box("Поиск по названию, описанию, пути…")
        self.tp_search.textChanged.connect(lambda: filter_table(self.tp_table, self.tp_search.text(), [0, 1, 2]))
        tp_bar.addWidget(self.tp_search)
        self.add_tp_btn = make_button("Добавить утилиту", "primary")
        self.add_tp_btn.clicked.connect(self._add_item)
        tp_bar.addWidget(self.add_tp_btn)
        self.edit_tp_btn = make_button("Изменить", "default")
        self.edit_tp_btn.clicked.connect(self._edit_item)
        tp_bar.addWidget(self.edit_tp_btn)
        self.del_tp_btn = make_button("Удалить", "danger")
        self.del_tp_btn.clicked.connect(self._delete_item)
        tp_bar.addWidget(self.del_tp_btn)
        self.run_tp_btn = make_button("Запустить", "success")
        self.run_tp_btn.clicked.connect(self._run_item)
        tp_bar.addWidget(self.run_tp_btn)
        self.open_tp_btn = make_button("Открыть папку", "ghost")
        self.open_tp_btn.clicked.connect(self._open_folder)
        tp_bar.addWidget(self.open_tp_btn)
        tp_bar.addStretch(1)
        self.tp_status = QLabel("")
        self.tp_status.setObjectName("dim")
        tp_bar.addWidget(self.tp_status)
        tp_card.add_layout(tp_bar)

        self.tp_table = make_table(
            ["Название", "Описание", "Путь", "Аргументы", "От админа", "Статус"],
            stretch_col=2, widths={0: 170, 1: 220, 3: 120, 4: 85, 5: 95}, min_height=180,
        )
        self.tp_table.itemSelectionChanged.connect(self._update_tp_buttons)
        self.tp_table.cellDoubleClicked.connect(lambda *_: self._run_item())
        self.tp_table.customContextMenuRequested.connect(self._tp_menu)
        tp_card.add(table_card(self.tp_table))
        self.lay.addWidget(tp_card)
        self.lay.addStretch(1)

        self._build_grid()
        self._load_items()
        self._update_tp_buttons()

    # ------------------------------------------------------------------
    # Run command / Windows tools
    # ------------------------------------------------------------------
    def _run_command(self):
        cmd = self.run_edit.text().strip()
        if not cmd:
            return
        ok, msg = tools.run_custom_command(cmd, as_admin=self.run_admin_chk.isChecked())
        self.notify(msg if ok else f"Ошибка: {msg}", "ok" if ok else "bad")
        if ok:
            self.run_edit.clear()

    def _build_grid(self, *args):
        while self.grid.count():
            item = self.grid.takeAt(0)
            w = item.widget()
            if w is not None:
                w.deleteLater()
        category = self.cat_combo.currentData()
        visible = [t for t in tools.WINDOWS_TOOLS if category is None or t["category"] == category]
        cols = 3
        for c in range(3):
            self.grid.setColumnStretch(c, 1)
        for c in range(cols, 4):
            self.grid.setColumnStretch(c, 0)
        for i, tool in enumerate(visible):
            btn = make_button(tool["name"] + ("  · admin" if tool.get("admin") else ""), "default")
            btn.setToolTip(tool["desc"] + ("\nТребуются права администратора." if tool.get("admin") else ""))
            btn.setMinimumHeight(38)
            btn.setStyleSheet("padding: 7px 6px;")
            btn.clicked.connect(lambda _checked=False, t=tool: self._launch_tool(t))
            self.grid.addWidget(btn, i // cols, i % cols)
        for c in range(cols):
            self.grid.setColumnStretch(c, 1)
        for c in range(cols, 4):
            self.grid.setColumnStretch(c, 0)

    def _launch_tool(self, tool: dict):
        def done(result):
            ok, msg = result
            self.notify(msg if ok else f"Ошибка: {msg}", "ok" if ok else "bad")

        run_task(self, lambda: tools.run_tool(tool), on_done=done, error_title="Не удалось запустить утилиту")

    # ------------------------------------------------------------------
    # Third-party utilities
    # ------------------------------------------------------------------
    def _load_items(self):
        try:
            self._items = tools.list_other_software()
        except Exception as exc:
            self._items = []
            self.notify(f"Не удалось прочитать список утилит: {exc}", "bad")
        sel = selected_data(self.tp_table)
        sel_folder = sel.get("folder") if isinstance(sel, dict) else None
        rows = []
        for item in self._items:
            rows.append(
                [
                    cell(item["name"], "#ffffff", data=item, bold=True),
                    cell(item.get("description") or "—", COLOR_MUTED, tooltip=item.get("description") or ""),
                    cell(item.get("path") or "—", COLOR_MUTED, tooltip=item.get("path") or ""),
                    cell(item.get("args") or "—", COLOR_MUTED),
                    cell("Да" if item.get("run_as_admin") else "Нет", COLOR_MUTED),
                    cell("Найден" if item.get("exists") else "Не найден", COLOR_OK if item.get("exists") else COLOR_BAD),
                ]
            )
        set_rows(self.tp_table, rows)
        if sel_folder:
            for r, item in enumerate(self._items):
                if item.get("folder") == sel_folder:
                    self.tp_table.selectRow(r)
                    break
        filter_table(self.tp_table, self.tp_search.text(), [0, 1, 2])
        self.tp_status.setText(f"Утилит: {len(self._items)}")
        self._update_tp_buttons()

    def _selected_item(self) -> dict | None:
        data = selected_data(self.tp_table)
        return data if isinstance(data, dict) else None

    def _update_tp_buttons(self):
        item = self._selected_item()
        self.edit_tp_btn.setEnabled(item is not None)
        self.del_tp_btn.setEnabled(item is not None)
        self.run_tp_btn.setEnabled(item is not None and bool(item.get("exists")))

    def _add_item(self):
        dlg = ToolDialog(self, "Новая сторонняя утилита")
        if dlg.exec() != QDialog.Accepted:
            return
        vals = dlg.values()
        try:
            tools.add_other_software(vals["name"], vals["description"], vals["path"], vals["args"], vals["run_as_admin"])
        except Exception as exc:
            info(self, "Не удалось добавить утилиту", str(exc))
            return
        self.notify("Утилита добавлена", "ok")
        self._load_items()

    def _edit_item(self):
        item = self._selected_item()
        if not item:
            return
        dlg = ToolDialog(self, "Изменение утилиты", item)
        if dlg.exec() != QDialog.Accepted:
            return
        vals = dlg.values()
        try:
            tools.update_other_software(item["folder"], vals["name"], vals["description"], vals["path"],
                                        vals["args"], vals["run_as_admin"])
        except Exception as exc:
            info(self, "Не удалось сохранить", str(exc))
            return
        self.notify("Изменения сохранены", "ok")
        self._load_items()

    def _delete_item(self):
        item = self._selected_item()
        if not item:
            return
        if self.main.config.get("confirm_actions", True):
            if not confirm(self, "Удаление утилиты", f"Удалить «{item['name']}» из списка сторонних утилит?",
                           "Удалить", danger=True,
                           detail=f"Будет удалена папка othersoftware\\{item['folder']} с файлом software.ini. Сама программа не удаляется."):
                return
        tools.remove_other_software(item["folder"])
        self.notify("Утилита удалена из списка", "ok")
        self._load_items()

    def _run_item(self):
        item = self._selected_item()
        if not item:
            return
        ok, msg = tools.run_other_software(item)
        self.notify(msg if ok else f"Ошибка: {msg}", "ok" if ok else "bad")

    def _open_folder(self):
        folder = paths.othersoftware_dir()
        folder.mkdir(parents=True, exist_ok=True)
        try:
            winapi.open_folder(folder)
        except Exception as exc:
            self.notify(f"Не удалось открыть папку: {exc}", "bad")

    def _tp_menu(self, pos):
        item = self._selected_item()
        if not item:
            return
        menu = QMenu(self)
        menu.addAction("Запустить", self._run_item).setEnabled(bool(item.get("exists")))
        menu.addAction("Изменить", self._edit_item)
        menu.addAction("Удалить", self._delete_item)
        menu.addSeparator()
        menu.addAction("Копировать путь", lambda: (QApplication.clipboard().setText(item.get("path") or ""),
                                                   self.notify("Скопировано", "ok")))
        menu.exec(self.tp_table.viewport().mapToGlobal(pos))

    def on_show(self):
        self._loaded = True
        self._load_items()
