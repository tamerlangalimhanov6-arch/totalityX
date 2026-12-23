"""File associations page: view, edit, backup and restore HKCR associations."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication, QComboBox, QDialog, QFileDialog, QHBoxLayout, QLabel, QLineEdit, QMenu, QPlainTextEdit,
    QVBoxLayout,
)

from ...core import associations, winapi
from ...core.logger import get_logger
from ..widgets import (
    COLOR_MUTED, PageHeader, cell, confirm, field, filter_table, info, make_button, make_table,
    search_box, select_row_by_data, set_rows, table_card,
)
from .base import BasePage

log = get_logger("ui.associations")


class TextDialog(QDialog):
    def __init__(self, parent, title: str, subtitle: str, label: str, initial: str = "", hint: str = "",
                 multiline: bool = False, ok_text: str = "Сохранить"):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumWidth(620)
        self._multiline = multiline
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 20, 22, 20)
        lay.setSpacing(14)

        head = QLabel(title)
        head.setObjectName("pageTitle")
        lay.addWidget(head)
        sub = QLabel(subtitle)
        sub.setObjectName("muted")
        sub.setWordWrap(True)
        lay.addWidget(sub)

        if multiline:
            self.editor = QPlainTextEdit()
            self.editor.setPlainText(initial)
            self.editor.setFixedHeight(90)
            widget = self.editor
        else:
            self.editor = QLineEdit(initial)
            widget = self.editor
        lay.addWidget(field(label, widget, hint))

        btns = QHBoxLayout()
        btns.addStretch(1)
        cancel = make_button("Отмена", "ghost")
        cancel.clicked.connect(self.reject)
        ok = make_button(ok_text, "primary")
        ok.clicked.connect(self.accept)
        btns.addWidget(cancel)
        btns.addWidget(ok)
        lay.addLayout(btns)

    def value(self) -> str:
        if self._multiline:
            return self.editor.toPlainText().strip()
        return self.editor.text().strip()


class RestoreDialog(QDialog):
    def __init__(self, parent, backups: list[Path]):
        super().__init__(parent)
        self.setWindowTitle("Восстановление ассоциаций")
        self.setMinimumWidth(560)
        self._backups = backups
        self.selected_path: Path | None = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 20, 22, 20)
        lay.setSpacing(14)
        head = QLabel("Восстановить ассоциации из копии")
        head.setObjectName("pageTitle")
        lay.addWidget(head)
        sub = QLabel("Выберите резервную копию. Будут восстановлены ProgID, описания и команды открытия.")
        sub.setObjectName("muted")
        sub.setWordWrap(True)
        lay.addWidget(sub)
        self.combo = QComboBox()
        for path in backups:
            self.combo.addItem(path.name, path)
        if not backups:
            self.combo.addItem("Резервные копии не найдены — выберите файл вручную", None)
        self.combo.setEnabled(bool(backups))
        lay.addWidget(field("Резервная копия", self.combo))
        browse_btn = make_button("Выбрать файл вручную…", "ghost")
        browse_btn.clicked.connect(self._browse)
        lay.addWidget(browse_btn, 0, Qt.AlignLeft)
        btns = QHBoxLayout()
        btns.addStretch(1)
        cancel = make_button("Отмена", "ghost")
        cancel.clicked.connect(self.reject)
        ok = make_button("Восстановить", "primary")
        ok.clicked.connect(self._accept)
        btns.addWidget(cancel)
        btns.addWidget(ok)
        lay.addLayout(btns)

    def _browse(self):
        file, _ = QFileDialog.getOpenFileName(self, "Выберите файл резервной копии", "", "JSON (*.json);;Все файлы (*.*)")
        if file:
            self.selected_path = Path(file)

    def _accept(self):
        if self.selected_path is None:
            data = self.combo.currentData()
            if data is None:
                return
            self.selected_path = Path(data)
        self.accept()


class AssociationsPage(BasePage):
    title = "Ассоциации файлов"

    def __init__(self, main):
        super().__init__(main)
        self._items: list[dict] = []
        self._pending_reload = False

        header = PageHeader(
            "Ассоциации файлов",
            "Типы файлов и команды их открытия из реестра (HKCR). Изменение системных ассоциаций требует прав администратора.",
        )
        self.lay.addWidget(header)

        if not winapi.is_admin():
            warn = QLabel("Изменение и восстановление ассоциаций записывает данные в HKCR и требует запуска от имени администратора.")
            warn.setObjectName("warningBanner")
            warn.setWordWrap(True)
            self.lay.addWidget(warn)

        bar = QHBoxLayout()
        bar.setSpacing(8)
        self.search = search_box("Поиск по расширению, ProgID, описанию, команде…")
        self.search.textChanged.connect(self._apply_filter)
        bar.addWidget(self.search)
        bar.addStretch(1)
        self.refresh_btn = make_button("Обновить", "ghost")
        self.refresh_btn.clicked.connect(self.reload)
        bar.addWidget(self.refresh_btn)
        self.backup_btn = make_button("Резервная копия", "ghost")
        self.backup_btn.clicked.connect(self._backup)
        bar.addWidget(self.backup_btn)
        self.restore_btn = make_button("Восстановить из копии…", "ghost")
        self.restore_btn.clicked.connect(self._restore)
        bar.addWidget(self.restore_btn)
        self.lay.addLayout(bar)

        actions = QHBoxLayout()
        actions.setSpacing(8)
        self.cmd_btn = make_button("Изменить команду", "primary")
        self.cmd_btn.clicked.connect(self._edit_command)
        self.desc_btn = make_button("Изменить описание", "default")
        self.desc_btn.clicked.connect(self._edit_description)
        self.progid_btn = make_button("Сменить ProgID", "default")
        self.progid_btn.clicked.connect(self._edit_progid)
        for b in (self.cmd_btn, self.desc_btn, self.progid_btn):
            actions.addWidget(b)
        actions.addStretch(1)
        self.status = QLabel("")
        self.status.setObjectName("dim")
        actions.addWidget(self.status)
        self.lay.addLayout(actions)

        self.table = make_table(
            ["Расширение", "ProgID", "Описание типа файлов", "Команда открытия"],
            stretch_col=3, widths={0: 95, 1: 190, 2: 230}, min_height=380,
        )
        self.table.itemSelectionChanged.connect(self._update_buttons)
        self.table.cellDoubleClicked.connect(lambda *_: self._edit_command())
        self.table.customContextMenuRequested.connect(self._menu)
        self.lay.addWidget(table_card(self.table), 1)
        self._update_buttons()

    # ------------------------------------------------------------------
    def reload(self):
        if self._loading:
            return
        self.refresh_btn.setEnabled(False)
        self.status.setText("Чтение реестра…")
        self.run(associations.list_associations, on_done=self._done, on_finished=self._finish,
                 on_error=self._error)
        self._update_buttons()

    def _done(self, items: list[dict]):
        self._items = items
        selected = self._selected()
        sel_ext = selected["ext"] if selected else None
        rows = []
        for a in items:
            rows.append(
                [
                    cell(a["ext"], "#ffffff", data=a, bold=True),
                    cell(a.get("progid") or "—", COLOR_MUTED, tooltip=a.get("progid") or ""),
                    cell(a.get("description") or "—", None, tooltip=a.get("description") or ""),
                    cell(a.get("command") or "—", COLOR_MUTED, tooltip=a.get("command") or ""),
                ]
            )
        set_rows(self.table, rows)
        if sel_ext:
            select_row_by_data(self.table, sel_ext, 0)
        self._apply_filter()
        self.status.setText(f"Расширений: {len(items)}")

    def _finish(self):
        self.refresh_btn.setEnabled(True)
        self._update_buttons()
        if self._pending_reload:
            self._pending_reload = False
            self.reload()

    def _error(self, msg: str):
        self.status.setText(f"Ошибка: {msg[:80]}")
        self.notify(f"Не удалось прочитать ассоциации: {msg}", "bad")

    def _apply_filter(self):
        filter_table(self.table, self.search.text(), [0, 1, 2, 3])

    def _selected(self) -> dict | None:
        row = self.table.currentRow()
        if row < 0:
            return None
        item = self.table.item(row, 0)
        data = item.data(Qt.UserRole) if item else None
        return data if isinstance(data, dict) else None

    def _update_buttons(self):
        sel = self._selected()
        enabled = sel is not None and not self._loading
        for b in (self.cmd_btn, self.desc_btn, self.progid_btn):
            b.setEnabled(enabled)
        if sel is not None:
            self.cmd_btn.setEnabled(enabled and bool(sel.get("progid") or sel.get("ext")))

    # ------------------------------------------------------------------
    def _admin_hint(self) -> str:
        return "" if winapi.is_admin() else "\n\nВнимание: программа запущена без прав администратора — запись в HKCR может быть отклонена."

    def _edit_command(self):
        sel = self._selected()
        if not sel or self._loading:
            return
        current = sel.get("command") or ""
        hint = r'Используйте %1 как имя файла, например: "C:\Program Files\App\app.exe" "%1"' + self._admin_hint()
        dlg = TextDialog(
            self, "Команда открытия",
            f"Тип файлов {sel['ext']} · ProgID: {sel.get('progid') or 'не задан'}. Путь команды: HKCR\\{sel.get('command_key')}",
            "Команда", current, hint, multiline=True, ok_text="Сохранить команду",
        )
        if dlg.exec() != QDialog.Accepted:
            return
        command = dlg.value()
        if not command:
            info(self, "Пустая команда", "Команда не может быть пустой.")
            return
        ok, msg = associations.set_command(sel["ext"], sel.get("progid") or "", command)
        self.notify(msg if ok else f"Ошибка: {msg}", "ok" if ok else "bad")
        if ok:
            self._pending_reload = True
            self.reload()

    def _edit_description(self):
        sel = self._selected()
        if not sel or self._loading:
            return
        if not sel.get("progid"):
            info(self, "Нет ProgID", "У расширения не задан ProgID. Сначала назначьте ProgID.", "")
            return
        dlg = TextDialog(
            self, "Описание типа файлов",
            f"{sel['ext']} · ProgID: {sel['progid']}. Описание отображается в проводнике Windows.",
            "Описание", sel.get("description") or "", "Например: Текстовый документ" + self._admin_hint(),
            ok_text="Сохранить описание",
        )
        if dlg.exec() != QDialog.Accepted:
            return
        ok, msg = associations.set_description(sel["ext"], sel["progid"], dlg.value())
        self.notify(msg if ok else f"Ошибка: {msg}", "ok" if ok else "bad")
        if ok:
            self._pending_reload = True
            self.reload()

    def _edit_progid(self):
        sel = self._selected()
        if not sel or self._loading:
            return
        hint = ("ProgID — имя программы, связанной с расширением. Обычно совпадает с именем приложения, "
                "например txtfile или MyApp.Document." + self._admin_hint())
        dlg = TextDialog(
            self, "Смена ProgID", f"Расширение {sel['ext']}: текущий ProgID — {sel.get('progid') or 'не задан'}.",
            "Новый ProgID", sel.get("progid") or "", hint, ok_text="Назначить",
        )
        if dlg.exec() != QDialog.Accepted:
            return
        if not dlg.value():
            info(self, "Нет ProgID", "Укажите ProgID.")
            return
        ok, msg = associations.set_association(sel["ext"], dlg.value())
        self.notify(msg if ok else f"Ошибка: {msg}", "ok" if ok else "bad")
        if ok:
            self._pending_reload = True
            self.reload()

    def _backup(self):
        try:
            target = associations.backup_associations()
        except Exception as exc:
            self.notify(f"Не удалось создать резервную копию: {exc}", "bad")
            return
        self.notify(f"Резервная копия сохранена: {target.name}", "ok")

    def _restore(self):
        if self._loading:
            return
        backups = associations.list_backups()
        dlg = RestoreDialog(self, backups)
        if dlg.exec() != QDialog.Accepted or dlg.selected_path is None:
            return
        path = dlg.selected_path
        if self.main.config.get("confirm_actions", True):
            if not confirm(
                self, "Восстановление ассоциаций",
                f"Восстановить ассоциации из файла «{path.name}»?",
                "Восстановить", danger=True,
                detail="Будут перезаписаны ProgID, описания и команды открытия для всех расширений из копии. "
                       "Текущее состояние не резервируется автоматически." + self._admin_hint(),
            ):
                return
        self.run(lambda: associations.restore_backup(path), on_done=self._restore_done,
                 on_finished=self._finish, on_error=lambda m: self.notify(f"Ошибка: {m}", "bad"))
        self._update_buttons()

    def _restore_done(self, result):
        restored, failed, errors = result
        if failed:
            self.notify(f"Восстановлено {restored}, ошибок {failed}", "warn")
            info(self, "Восстановление завершено с ошибками",
                 f"Восстановлено расширений: {restored}. Не удалось: {failed}.",
                 "\n".join(errors))
        else:
            self.notify(f"Ассоциации восстановлены: {restored} расширений", "ok")
        self._pending_reload = True

    def _menu(self, pos):
        sel = self._selected()
        if not sel:
            return
        menu = QMenu(self)
        menu.addAction("Изменить команду", self._edit_command)
        menu.addAction("Изменить описание", self._edit_description)
        menu.addAction("Сменить ProgID", self._edit_progid)
        menu.addSeparator()
        menu.addAction("Копировать команду", lambda: self._copy(sel.get("command") or ""))
        menu.addAction("Копировать ProgID", lambda: self._copy(sel.get("progid") or ""))
        menu.exec(self.table.viewport().mapToGlobal(pos))

    def _copy(self, text: str):
        QApplication.clipboard().setText(text)
        self.notify("Скопировано в буфер обмена", "ok")

    def on_show(self):
        if self._loaded:
            return
        self._loaded = True
        self.reload()
