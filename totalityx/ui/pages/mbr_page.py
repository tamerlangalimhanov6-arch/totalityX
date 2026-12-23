"""MBR backup and restore page."""
from __future__ import annotations

from PySide6.QtWidgets import QComboBox, QDialog, QHBoxLayout, QLabel, QVBoxLayout

from ...core import mbr, winapi
from ..widgets import (
    COLOR_BAD, COLOR_MUTED, COLOR_OK, COLOR_WARN, Card, PageHeader, cell, confirm, field, info,
    make_button, make_table, run_task, select_row_by_data, selected_data, set_rows, table_card,
)
from .base import BasePage


class MbrPage(BasePage):
    title = "MBR — загрузочная запись"

    def __init__(self, main):
        super().__init__(main)
        self._disks: list[dict] = []
        self._backups: list[dict] = []
        self._preview_token = 0
        self._pending_reload = False
        self._disks_loaded = False

        header = PageHeader(
            "MBR — загрузочная запись",
            "Резервное копирование и восстановление первого сектора физического диска (512 байт): таблица разделов и код загрузчика.",
        )
        self.lay.addWidget(header)

        warn = QLabel(
            "Внимание: неверная запись MBR может сделать систему незагружаемой. Восстанавливайте только проверенную копию "
            "и только на тот диск, с которого она была снята. Операции чтения и записи физического диска требуют прав администратора."
        )
        warn.setObjectName("warningBanner")
        warn.setWordWrap(True)
        self.lay.addWidget(warn)

        # ----------------------- disks card -----------------------
        disk_card = Card("Физические диски")
        disk_actions = QHBoxLayout()
        disk_actions.setSpacing(8)
        self.disk_combo = QComboBox()
        self.disk_combo.setMinimumWidth(420)
        self.disk_combo.currentIndexChanged.connect(self._disk_changed)
        disk_actions.addWidget(self.disk_combo, 1)
        self.disk_refresh_btn = make_button("Обновить", "ghost")
        self.disk_refresh_btn.clicked.connect(self._load_disks)
        disk_actions.addWidget(self.disk_refresh_btn)
        self.backup_btn = make_button("Создать бэкап MBR", "primary")
        self.backup_btn.clicked.connect(self._create_backup)
        disk_actions.addWidget(self.backup_btn)
        disk_card.add_layout(disk_actions)

        self.disk_info = QLabel("Выберите диск, чтобы увидеть таблицу разделов.")
        self.disk_info.setObjectName("muted")
        self.disk_info.setWordWrap(True)
        disk_card.add(self.disk_info)

        self.part_table = make_table(
            ["Раздел", "Активный", "Тип раздела", "Начальный сектор (LBA)", "Размер"],
            stretch_col=2, widths={0: 80, 1: 95, 3: 170, 4: 130}, min_height=150,
        )
        disk_card.add(table_card(self.part_table))
        self.lay.addWidget(disk_card)

        # ----------------------- backups card -----------------------
        backups_card = Card("Резервные копии MBR")
        b_actions = QHBoxLayout()
        b_actions.setSpacing(8)
        self.restore_btn = make_button("Восстановить выбранную на диск…", "danger")
        self.restore_btn.clicked.connect(self._restore_selected)
        self.delete_btn = make_button("Удалить копию", "ghost")
        self.delete_btn.clicked.connect(self._delete_selected)
        self.open_folder_btn = make_button("Открыть папку копий", "ghost")
        self.open_folder_btn.clicked.connect(self._open_folder)
        for b in (self.restore_btn, self.delete_btn, self.open_folder_btn):
            b_actions.addWidget(b)
        b_actions.addStretch(1)
        self.backup_status = QLabel("")
        self.backup_status.setObjectName("dim")
        b_actions.addWidget(self.backup_status)
        backups_card.add_layout(b_actions)

        self.backup_table = make_table(
            ["Файл", "Диск", "Модель", "Создана", "Тип", "Размер"],
            stretch_col=2, widths={0: 260, 1: 70, 3: 160, 4: 110, 5: 90}, min_height=220,
        )
        self.backup_table.itemSelectionChanged.connect(self._update_buttons)
        backups_card.add(table_card(self.backup_table))
        backups_card.add(self._hint(
            "Файл копии (.mbr) содержит ровно 512 байт первого сектора — его можно сохранить и использовать "
            "для восстановления из среды восстановления Windows. Рядом хранится файл метаданных .mbr.json."
        ))
        self.lay.addWidget(backups_card, 1)

        self._update_buttons()

    @staticmethod
    def _hint(text: str) -> QLabel:
        lbl = QLabel(text)
        lbl.setObjectName("dim")
        lbl.setWordWrap(True)
        return lbl

    # ------------------------------------------------------------------
    def _load_disks(self):
        if self._loading:
            return
        self.disk_refresh_btn.setEnabled(False)
        self.disk_info.setText("Получение списка дисков…")
        self.run(mbr.disk_info, on_done=self._disks_done, on_error=self._disks_error,
                 on_finished=self._disks_finish)

    def _disks_done(self, disks: list[dict]):
        self._disks = disks
        self._disks_loaded = True
        prev = self.disk_combo.currentData()
        prev_index = prev.get("index") if isinstance(prev, dict) else None
        self.disk_combo.blockSignals(True)
        self.disk_combo.clear()
        for d in disks:
            size = winapi.format_bytes(d["size"]) if d.get("size") else "размер неизвестен"
            style = d.get("partition_style") or "?"
            text = f"Диск {d['index']}: {d['model']} — {size} · {d.get('interface') or '?'} · {style}"
            self.disk_combo.addItem(text, d)
        self.disk_combo.blockSignals(False)
        if prev_index is not None:
            for i, d in enumerate(disks):
                if d["index"] == prev_index:
                    self.disk_combo.setCurrentIndex(i)
                    break
        self._disk_changed()
        self._update_buttons()

    def _disks_error(self, msg: str):
        self.disk_info.setText(f"Не удалось получить список дисков: {msg}")
        self.notify(f"Ошибка списка дисков: {msg}", "bad")

    def _disks_finish(self):
        self.disk_refresh_btn.setEnabled(True)
        self._update_buttons()

    def _selected_disk(self) -> dict | None:
        data = self.disk_combo.currentData()
        return data if isinstance(data, dict) else None

    def _disk_changed(self, *args):
        disk = self._selected_disk()
        self._update_buttons()
        if not disk:
            self.disk_info.setText("Физические диски не найдены. Запустите программу от имени администратора.")
            set_rows(self.part_table, [])
            return
        self._preview_token += 1
        token = self._preview_token
        index = disk["index"]
        self.disk_info.setText(f"Чтение первого сектора диска {index}…")
        style = disk.get("partition_style") or "неизвестно"
        model = disk.get("model") or "Диск"

        def done(data: bytes):
            if token != self._preview_token:
                return
            info_ = mbr.parse_mbr(data)
            sig = info_["signature"] or "—"
            if info_["valid"]:
                kind = "GPT (защитный MBR)" if info_["is_gpt"] else "MBR"
                self.disk_info.setText(
                    f"Диск {index}: {model} · стиль разделов: {style} · подпись сектора: {sig} ({kind})"
                )
            else:
                self.disk_info.setText(
                    f"Диск {index}: {model} · стиль разделов: {style} · подпись MBR не найдена (сигнатура: {sig}). "
                    "Возможно, диск не инициализирован или используется нестандартная разметка."
                )
            rows = []
            for p in info_["partitions"]:
                rows.append(
                    [
                        cell(str(p["index"]), COLOR_MUTED),
                        cell("Да" if p["active"] else "—", COLOR_OK if p["active"] else COLOR_MUTED),
                        cell(p["type"], "#ffffff"),
                        cell(str(p["lba"]), COLOR_MUTED),
                        cell(winapi.format_bytes(p["size"]), None),
                    ]
                )
            set_rows(self.part_table, rows)
            if not rows:
                self.disk_info.setText(self.disk_info.text() + " · записи таблицы разделов отсутствуют")

        def error(msg: str):
            if token != self._preview_token:
                return
            self.disk_info.setText(
                f"Диск {index}: не удалось прочитать первый сектор — {msg}. "
                "Для чтения физического диска обычно нужны права администратора."
            )
            set_rows(self.part_table, [])

        run_task(self, lambda: mbr.read_sector(index), on_done=done, on_error=error)

    # ------------------------------------------------------------------
    def _load_backups(self):
        try:
            self._backups = mbr.list_backups()
        except Exception as exc:
            self.notify(f"Не удалось прочитать список копий: {exc}", "bad")
            self._backups = []
        sel = selected_data(self.backup_table)
        sel_name = sel.get("name") if isinstance(sel, dict) else None
        rows = []
        for b in self._backups:
            kind = "—"
            if b.get("is_gpt"):
                kind = "GPT (защитный)"
            elif b.get("valid_mbr"):
                kind = "MBR"
            elif b.get("valid_mbr") is False:
                kind = "Без подписи"
            rows.append(
                [
                    cell(b["name"], "#ffffff", data=b, tooltip=str(b["path"])),
                    cell("—" if b.get("disk") is None else f"Диск {b['disk']}", COLOR_MUTED),
                    cell(b.get("model") or "—", COLOR_MUTED, tooltip=b.get("model") or ""),
                    cell(b.get("created") or "—", COLOR_MUTED),
                    cell(kind, COLOR_WARN if kind == "Без подписи" else COLOR_MUTED),
                    cell(winapi.format_bytes(b.get("size", 0)), COLOR_MUTED),
                ]
            )
        set_rows(self.backup_table, rows)
        if sel_name:
            for r, b in enumerate(self._backups):
                if b["name"] == sel_name:
                    self.backup_table.selectRow(r)
                    break
        self.backup_status.setText(f"Копий: {len(self._backups)}")
        self._update_buttons()

    def _selected_backup(self) -> dict | None:
        data = selected_data(self.backup_table)
        return data if isinstance(data, dict) else None

    def _update_buttons(self):
        busy = self._loading
        disk = self._selected_disk()
        backup = self._selected_backup()
        self.backup_btn.setEnabled(disk is not None and not busy)
        self.disk_refresh_btn.setEnabled(not busy)
        self.restore_btn.setEnabled(disk is not None and backup is not None and not busy)
        self.delete_btn.setEnabled(backup is not None and not busy)

    # ------------------------------------------------------------------
    def _create_backup(self):
        disk = self._selected_disk()
        if not disk or self._loading:
            return
        index = disk["index"]
        text = f"Создать резервную копию MBR диска {index} ({disk.get('model')})?"
        if self.main.config.get("confirm_actions", True):
            if not confirm(self, "Резервное копирование MBR", text, "Создать копию", danger=False,
                           detail="Будет прочитан первый сектор (512 байт) физического диска и сохранён в папку резервных копий."):
                return
        self.run(lambda: mbr.create_backup(index, disk.get("model") or ""), on_done=self._create_done,
                 on_error=lambda m: self.notify(f"Не удалось создать копию: {m}", "bad"),
                 on_finished=self._finish_reload)
        self._update_buttons()

    def _create_done(self, path):
        self.notify(f"Резервная копия MBR создана: {path.name}", "ok")
        self._pending_reload = True

    def _restore_selected(self):
        backup = self._selected_backup()
        disk = self._selected_disk()
        if not backup or not disk or self._loading:
            return
        detail = (
            f"Файл копии: {backup['name']}\nЦелевой диск: {disk['index']} — {disk.get('model')}\n\n"
            "Первый сектор целевого диска будет перезаписан. Если копия от другого диска или повреждена, "
            "Windows может перестать загружаться. Текущий MBR не резервируется автоматически."
        )
        if backup.get("disk") is not None and backup["disk"] != disk["index"]:
            detail += f"\n\nВНИМАНИЕ: копия снята с диска {backup['disk']}, а выбрана запись на диск {disk['index']}!"
        if self.main.config.get("confirm_actions", True):
            if not confirm(
                self, "Восстановление MBR",
                f"Записать MBR из «{backup['name']}» на диск {disk['index']}?",
                "Записать MBR", danger=True, detail=detail,
            ):
                return
        index = disk["index"]
        path = backup["path"]
        self.run(lambda: mbr.restore_backup(index, path), on_done=self._restore_done,
                 on_error=lambda m: self.notify(f"Ошибка восстановления: {m}", "bad"),
                 on_finished=self._finish_reload)
        self._update_buttons()

    def _restore_done(self, result):
        ok, msg = result
        if ok:
            self.notify(msg, "ok")
            info(self, "MBR восстановлен", msg)
        else:
            self.notify(f"Не удалось восстановить MBR: {msg}", "bad")
            info(self, "Ошибка восстановления MBR", msg)
        self._pending_reload = False

    def _delete_selected(self):
        backup = self._selected_backup()
        if not backup or self._loading:
            return
        if self.main.config.get("confirm_actions", True):
            if not confirm(self, "Удаление копии MBR", f"Удалить файл резервной копии «{backup['name']}»?",
                           "Удалить", danger=True, detail=str(backup["path"])):
                return
        if mbr.delete_backup(backup["path"]):
            self.notify("Резервная копия удалена", "ok")
        else:
            self.notify("Не удалось удалить файл копии", "bad")
        self._load_backups()

    def _open_folder(self):
        from ...core import paths

        try:
            winapi.open_folder(paths.backups_dir())
        except Exception as exc:
            self.notify(f"Не удалось открыть папку: {exc}", "bad")

    # ------------------------------------------------------------------
    def _finish_reload(self):
        self._update_buttons()
        if self._pending_reload:
            self._pending_reload = False
            self._load_backups()
        if self._disk_changed is not None and self._disks_loaded:
            self._disk_changed()

    def on_show(self):
        if self._loaded:
            return
        self._loaded = True
        self._load_disks()
        self._load_backups()
