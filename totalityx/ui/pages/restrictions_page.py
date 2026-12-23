"""Restrictions page: scan and remove Windows policy restrictions."""
from __future__ import annotations

from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox, QDialog, QHBoxLayout, QLabel, QLineEdit, QMenu, QPlainTextEdit, QComboBox, QTabWidget,
    QVBoxLayout, QWidget,
)

from ...core import paths, restrictions, winapi
from ...core.restrictions import BasicRestriction, CustomRule, Restriction
from ..widgets import (
    COLOR_BAD, COLOR_INFO, COLOR_MUTED, COLOR_OK, COLOR_WARN, PageHeader, cell, confirm, field,
    filter_table, info, make_button, make_table, search_box, select_row_by_data, set_rows, table_card,
)
from .base import BasePage


def _fmt_value(r: Restriction) -> str:
    v = r.value_data
    if isinstance(v, (bytes, bytearray)):
        return f"{len(v)} байт: {bytes(v[:16]).hex(' ').upper()}{'…' if len(v) > 16 else ''}"
    if v is None:
        return "—"
    text = str(v)
    if len(text) > 90:
        text = text[:87] + "…"
    return text


class AddRuleDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Новое пользовательское правило")
        self.setMinimumWidth(560)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 20, 22, 20)
        lay.setSpacing(14)

        title = QLabel("Пользовательское ограничение")
        title.setObjectName("pageTitle")
        lay.addWidget(title)
        sub = QLabel("Правило сохраняется в папку restrictions как файл .rsu и учитывается при сканировании.")
        sub.setObjectName("muted")
        sub.setWordWrap(True)
        lay.addWidget(sub)

        hive_row = QHBoxLayout()
        hive_row.setSpacing(14)
        self.chk_hklm = QCheckBox("HKLM (все пользователи)")
        self.chk_hklm.setChecked(True)
        self.chk_hkcu = QCheckBox("HKCU (текущий пользователь)")
        self.chk_hku = QCheckBox("HKU")
        self.chk_hkcr = QCheckBox("HKCR")
        for chk in (self.chk_hklm, self.chk_hkcu, self.chk_hku, self.chk_hkcr):
            hive_row.addWidget(chk)
        hive_row.addStretch(1)
        lay.addWidget(field("Ветки реестра", self._wrap_layout(hive_row)))

        self.key_edit = QLineEdit()
        self.key_edit.setPlaceholderText(r"Например: Software\Microsoft\Windows\CurrentVersion\Policies\System")
        lay.addWidget(field("Раздел реестра", self.key_edit))

        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText("Например: DisableTaskMgr")
        lay.addWidget(field("Имя параметра", self.name_edit))

        self.desc_edit = QLineEdit()
        self.desc_edit.setPlaceholderText("Что означает это ограничение")
        lay.addWidget(field("Описание", self.desc_edit))

        self.value_edit = QLineEdit("0")
        self.value_edit.setPlaceholderText("Оставьте пустым, чтобы удалять параметр")
        lay.addWidget(field("Значение для снятия ограничения", self.value_edit,
                            "Параметр считается активным, если его значение отличается от указанного. Пусто — удалять параметр."))

        self.error_label = QLabel("")
        self.error_label.setStyleSheet("color: #f87171;")
        self.error_label.setWordWrap(True)
        lay.addWidget(self.error_label)

        btns = QHBoxLayout()
        btns.addStretch(1)
        cancel = make_button("Отмена", "ghost")
        cancel.clicked.connect(self.reject)
        ok = make_button("Сохранить правило", "primary")
        ok.clicked.connect(self._accept)
        btns.addWidget(cancel)
        btns.addWidget(ok)
        lay.addLayout(btns)

    def _wrap_layout(self, layout) -> QWidget:
        w = QWidget()
        w.setLayout(layout)
        layout.setContentsMargins(0, 0, 0, 0)
        return w

    def _accept(self):
        hives = []
        if self.chk_hklm.isChecked():
            hives.append("HKLM")
        if self.chk_hkcu.isChecked():
            hives.append("HKCU")
        if self.chk_hku.isChecked():
            hives.append("HKU")
        if self.chk_hkcr.isChecked():
            hives.append("HKCR")
        raw_val = self.value_edit.text().strip()
        disable_value = None
        if raw_val:
            try:
                disable_value = int(raw_val, 0)
            except ValueError:
                self.error_label.setText("Значение должно быть целым числом (например, 0) или пустым.")
                return
        try:
            restrictions.add_custom_restriction(
                hives, self.key_edit.text(), self.name_edit.text(), self.desc_edit.text(), disable_value
            )
        except Exception as exc:
            self.error_label.setText(str(exc))
            return
        self.accept()


class RestrictionsPage(BasePage):
    title = "Ограничения"

    def __init__(self, main):
        super().__init__(main)
        self._restrictions: list[Restriction] = []
        self._rules: list[CustomRule] = []
        self._pending_reload = False
        self._scanning = False

        header = PageHeader(
            "Ограничения Windows",
            "Поиск и снятие политик, блокирующих диспетчер задач, редактор реестра, командную строку, панель управления и другое.",
        )
        self.scan_btn = make_button("Сканировать", "primary")
        self.scan_btn.clicked.connect(lambda: self.scan())
        header.actions.addWidget(self.scan_btn)
        self.backup_btn = make_button("Резервная копия", "ghost")
        self.backup_btn.clicked.connect(self._backup)
        header.actions.addWidget(self.backup_btn)
        self.lay.addWidget(header)

        self.banner = QLabel("Сканирование ещё не выполнялось.")
        self.banner.setObjectName("infoBanner")
        self.banner.setWordWrap(True)
        self.lay.addWidget(self.banner)

        self.tabs = QTabWidget()
        self.lay.addWidget(self.tabs, 1)

        # ---------------- found restrictions ----------------
        tab1 = QWidget()
        t1 = QVBoxLayout(tab1)
        t1.setContentsMargins(0, 12, 0, 0)
        t1.setSpacing(10)

        bar = QHBoxLayout()
        bar.setSpacing(8)
        self.search = search_box("Поиск по названию, описанию, разделу…")
        self.search.textChanged.connect(self._apply_filter)
        bar.addWidget(self.search)
        self.kind_combo = QComboBox()
        self.kind_combo.setMinimumWidth(190)
        self.kind_combo.addItem("Все типы", None)
        for label, value in (("Политики", "basic"), ("DisallowRun", "disallow"), ("Debugger (IFEO)", "debugger"),
                             ("Scancode Map", "scancode"), ("Кастомные", "custom")):
            self.kind_combo.addItem(label, value)
        self.kind_combo.currentIndexChanged.connect(self._apply_filter)
        bar.addWidget(self.kind_combo)
        bar.addStretch(1)
        self.status = QLabel("")
        self.status.setObjectName("dim")
        bar.addWidget(self.status)
        t1.addLayout(bar)

        actions = QHBoxLayout()
        actions.setSpacing(8)
        self.unlock_btn = make_button("Снять выбранные", "success")
        self.unlock_btn.clicked.connect(self._unlock_selected)
        self.unlock_all_btn = make_button("Снять все ограничения", "default")
        self.unlock_all_btn.clicked.connect(self._unlock_all)
        self.regedit_btn = make_button("Открыть в regedit", "ghost")
        self.regedit_btn.clicked.connect(self._open_regedit)
        for b in (self.unlock_btn, self.unlock_all_btn, self.regedit_btn):
            actions.addWidget(b)
        actions.addStretch(1)
        t1.addLayout(actions)

        self.table = make_table(
            ["Тип", "Название", "Описание", "Расположение", "Значение"],
            stretch_col=3, widths={0: 110, 1: 205, 2: 300, 4: 150}, min_height=330, multi=True,
        )
        self.table.itemSelectionChanged.connect(self._update_buttons)
        self.table.customContextMenuRequested.connect(self._menu)
        t1.addWidget(table_card(self.table), 1)
        self.tabs.addTab(tab1, "Найденные ограничения")

        # ---------------- custom rules ----------------
        tab2 = QWidget()
        t2 = QVBoxLayout(tab2)
        t2.setContentsMargins(0, 12, 0, 0)
        t2.setSpacing(10)
        note = QLabel(
            "Правила хранятся в папке restrictions в формате .rsu. Поддерживаются как формат totalityX, так и "
            "старый формат SimpleUnlocker (RestrictionKey / RestrictionName / RestrictionHive / DisableValue)."
        )
        note.setObjectName("infoBanner")
        note.setWordWrap(True)
        t2.addWidget(note)
        r_actions = QHBoxLayout()
        r_actions.setSpacing(8)
        self.add_rule_btn = make_button("Добавить правило", "primary")
        self.add_rule_btn.clicked.connect(self._add_rule)
        self.del_rule_btn = make_button("Удалить правило", "danger")
        self.del_rule_btn.clicked.connect(self._delete_rule)
        self.open_rules_btn = make_button("Открыть папку правил", "ghost")
        self.open_rules_btn.clicked.connect(self._open_rules_folder)
        for b in (self.add_rule_btn, self.del_rule_btn, self.open_rules_btn):
            r_actions.addWidget(b)
        r_actions.addStretch(1)
        self.rules_status = QLabel("")
        self.rules_status.setObjectName("dim")
        r_actions.addWidget(self.rules_status)
        t2.addLayout(r_actions)
        self.rules_table = make_table(
            ["Файл", "Название", "Ветки", "Раздел реестра", "Параметр", "Значение для снятия", "Описание"],
            stretch_col=3, widths={0: 170, 1: 170, 2: 110, 4: 160, 5: 130}, min_height=330,
        )
        self.rules_table.itemSelectionChanged.connect(self._update_buttons)
        t2.addWidget(table_card(self.rules_table), 1)
        self.tabs.addTab(tab2, "Пользовательские правила (.rsu)")

        self._update_buttons()

    # ------------------------------------------------------------------
    # Scanning
    # ------------------------------------------------------------------
    def scan(self):
        if self._scanning:
            return
        self._scanning = True
        self.scan_btn.setEnabled(False)
        self.scan_btn.setText("Сканирование…")
        self.status.setText("Сканирование реестра…")

        def work():
            found = restrictions.scan_restrictions()
            rules = restrictions.list_custom_rules()
            return found, rules

        self.run(work, on_done=self._scan_done, on_error=self._scan_error, on_finished=self._scan_finish)
        self._update_buttons()

    def _scan_finish(self):
        self._scanning = False
        self.scan_btn.setEnabled(True)
        self.scan_btn.setText("Сканировать")
        self._update_buttons()
        if self._pending_reload:
            self._pending_reload = False
            self.scan()

    def _scan_error(self, msg: str):
        self.banner.setText(f"Ошибка сканирования: {msg}")
        self.banner.setObjectName("warningBanner")
        self._restyle(self.banner)

    def _restyle(self, widget):
        widget.style().unpolish(widget)
        widget.style().polish(widget)

    def _scan_done(self, result):
        found, rules = result
        self._restrictions = found
        self._rules = rules
        sel = self._selected_restriction()
        sel_key = self._rkey(sel) if sel else None
        rows = []
        for r in found:
            color = COLOR_BAD if r.kind in ("basic", "disallow", "debugger", "scancode") else COLOR_WARN
            rows.append(
                [
                    cell(r.kind_label, color, data=r, bold=True),
                    cell(r.name, "#ffffff", bold=True, tooltip=r.name),
                    cell(r.description, COLOR_MUTED, tooltip=r.description),
                    cell(r.location, None, tooltip=r.location),
                    cell(_fmt_value(r), COLOR_MUTED, tooltip=str(r.value_data)),
                ]
            )
        set_rows(self.table, rows)
        if sel_key:
            for i, r in enumerate(found):
                if self._rkey(r) == sel_key:
                    self.table.selectRow(i)
                    break
        self._apply_filter()
        # custom rules table
        rule_rows = []
        for rule in rules:
            rule_rows.append(
                [
                    cell(rule.file, "#ffffff", data=rule),
                    cell(rule.name, None),
                    cell(", ".join(rule.hives), COLOR_MUTED),
                    cell(rule.key, COLOR_MUTED, tooltip=rule.key),
                    cell(rule.name, COLOR_MUTED),
                    cell("удалить параметр" if rule.disable_value is None else str(rule.disable_value), COLOR_MUTED),
                    cell(rule.description, COLOR_MUTED, tooltip=rule.description),
                ]
            )
        set_rows(self.rules_table, rule_rows)
        self.rules_status.setText(f"Правил: {len(rules)}")
        self.status.setText(f"Найдено ограничений: {len(found)}")
        if found:
            self.banner.setText(
                f"Обнаружено ограничений: {len(found)}. Рекомендуется сначала сделать резервную копию, "
                "затем нажать «Снять все ограничения» или выбрать нужные строки."
            )
            self.banner.setObjectName("warningBanner")
        else:
            self.banner.setText("Ограничений не обнаружено — политики, DisallowRun, IFEO Debugger и Scancode Map в порядке.")
            self.banner.setObjectName("infoBanner")
        self._restyle(self.banner)
        self._update_buttons()

    def _apply_filter(self):
        filter_table(self.table, self.search.text(), [1, 2, 3])
        kind = self.kind_combo.currentData()
        if kind:
            for r in range(self.table.rowCount()):
                item = self.table.item(r, 0)
                res = item.data(Qt.UserRole) if item else None
                if res is None or res.kind != kind:
                    self.table.setRowHidden(r, True)

    @staticmethod
    def _rkey(r: Restriction):
        return (r.kind, r.hive, r.key, r.name)

    # ------------------------------------------------------------------
    # Selection & buttons
    # ------------------------------------------------------------------
    def _selected_restrictions(self) -> list[Restriction]:
        result = []
        rows = sorted({idx.row() for idx in self.table.selectionModel().selectedRows()}) if self.table.selectionModel() else []
        for row in rows:
            item = self.table.item(row, 0)
            if item is not None and isinstance(item.data(Qt.UserRole), Restriction):
                result.append(item.data(Qt.UserRole))
        return result

    def _selected_restriction(self) -> Restriction | None:
        items = self._selected_restrictions()
        return items[0] if items else None

    def _selected_rule(self) -> CustomRule | None:
        row = self.rules_table.currentRow()
        if row < 0:
            return None
        item = self.rules_table.item(row, 0)
        return item.data(Qt.UserRole) if item else None

    def _update_buttons(self):
        busy = self._loading or self._scanning
        sel = self._selected_restrictions()
        self.unlock_btn.setEnabled(bool(sel) and not busy)
        self.unlock_btn.setText(f"Снять выбранные ({len(sel)})" if len(sel) > 1 else "Снять выбранные")
        self.unlock_all_btn.setEnabled(bool(self._restrictions) and not busy)
        self.regedit_btn.setEnabled(len(sel) == 1 and not busy)
        self.backup_btn.setEnabled(bool(self._restrictions) and not busy)
        self.del_rule_btn.setEnabled(self._selected_rule() is not None and not busy)
        self.add_rule_btn.setEnabled(not busy)

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------
    def _backup(self):
        if not self._restrictions:
            return
        try:
            target = restrictions.backup_restrictions(self._restrictions)
        except Exception as exc:
            self.notify(f"Не удалось создать резервную копию: {exc}", "bad")
            return
        if target:
            self.notify(f"Резервная копия сохранена: {target.name}", "ok")

    def _maybe_backup(self, items: list[Restriction]) -> str:
        if not self.main.config.get("backup_before_fix", True) or not items:
            return ""
        try:
            target = restrictions.backup_restrictions(items)
            return f"Создана резервная копия: {target.name}" if target else ""
        except Exception as exc:
            self.notify(f"Не удалось сделать резервную копию: {exc}", "warn")
            return ""

    def _unlock_selected(self):
        items = self._selected_restrictions()
        if not items or self._loading:
            return
        self._unlock(items)

    def _unlock_all(self):
        if not self._restrictions or self._loading:
            return
        self._unlock(list(self._restrictions), all_mode=True)

    def _unlock(self, items: list[Restriction], all_mode: bool = False):
        names = ", ".join(sorted({r.name for r in items})[:8])
        if len(items) > 8:
            names += "…"
        text = (
            f"Снять все найденные ограничения ({len(items)} шт.)?" if all_mode
            else f"Снять выбранные ограничения ({len(items)} шт.)?"
        )
        detail = f"Будут изменены параметры реестра: {names}."
        if self.main.config.get("backup_before_fix", True):
            detail += "\nПеред изменением автоматически создаётся резервная копия в папке резервных копий."
        if items and any(r.kind == "scancode" for r in items):
            detail += "\nScancode Map будет удалён — для применения потребуется перезагрузка."
        if self.main.config.get("confirm_actions", True):
            if not confirm(self, "Снятие ограничений", text, "Снять ограничения", danger=False, detail=detail):
                return
        backup_note = self._maybe_backup(items)

        def work():
            results = []
            for r in items:
                ok, msg = restrictions.unlock_restriction(r)
                results.append((r, ok, msg))
            return results

        self.run(work, on_done=lambda results: self._unlock_done(results, backup_note),
                 on_error=lambda msg: self.notify(f"Ошибка: {msg}", "bad"),
                 on_finished=self._unlock_finish)
        self._update_buttons()

    def _unlock_done(self, results, backup_note: str):
        ok_count = sum(1 for _, ok, _ in results if ok)
        errors = [f"{r.name} ({r.location}): {msg}" for r, ok, msg in results if not ok]
        if errors:
            self.notify(f"Снято {ok_count} из {len(results)} ограничений", "warn")
            info(self, "Часть ограничений не снята",
                 f"Успешно снято: {ok_count} из {len(results)}. " + backup_note,
                 "\n".join(errors[:10]))
        else:
            self.notify(f"Снято ограничений: {ok_count}. {backup_note}".strip(), "ok")
        self._pending_reload = True

    def _unlock_finish(self):
        self._update_buttons()
        if self._pending_reload:
            self._pending_reload = False
            self.scan()

    def _open_regedit(self):
        r = self._selected_restriction()
        if not r:
            return
        if self.main.config.get("confirm_actions", True):
            if not confirm(self, "Открыть редактор реестра",
                           f"Открыть regedit в разделе {r.location}?",
                           "Открыть", detail="Все запущенные окна редактора реестра будут закрыты, чтобы перейти к нужному разделу."):
                return
        try:
            restrictions.open_in_regedit(r)
            self.notify("Редактор реестра открывается…", "ok")
        except Exception as exc:
            self.notify(f"Не удалось открыть regedit: {exc}", "bad")

    def _add_rule(self):
        dlg = AddRuleDialog(self)
        if dlg.exec() == QDialog.Accepted:
            self.notify("Правило добавлено", "ok")
            self.scan()

    def _delete_rule(self):
        rule = self._selected_rule()
        if not rule:
            return
        if self.main.config.get("confirm_actions", True):
            if not confirm(self, "Удаление правила", f"Удалить файл правила «{rule.file}»?", "Удалить",
                           danger=True, detail=f"{rule.name} — {rule.location}"):
                return
        try:
            restrictions.delete_custom_rule(rule.file)
            self.notify("Правило удалено", "ok")
        except Exception as exc:
            self.notify(f"Не удалось удалить правило: {exc}", "bad")
            return
        self.scan()

    def _open_rules_folder(self):
        try:
            winapi.open_folder(paths.restrictions_dir())
        except Exception as exc:
            self.notify(f"Не удалось открыть папку: {exc}", "bad")

    def _menu(self, pos):
        r = self._selected_restriction()
        if not r:
            return
        menu = QMenu(self)
        menu.addAction("Снять ограничение", self._unlock_selected)
        menu.addAction("Открыть в regedit", self._open_regedit)
        menu.addSeparator()
        from PySide6.QtWidgets import QApplication

        menu.addAction("Копировать расположение", lambda: (QApplication.clipboard().setText(r.location),
                                                             self.notify("Скопировано", "ok")))
        menu.exec(self.table.viewport().mapToGlobal(pos))

    # ------------------------------------------------------------------
    def on_show(self):
        if self._loaded:
            return
        self._loaded = True
        self.scan()
