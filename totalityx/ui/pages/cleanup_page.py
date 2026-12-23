"""Disk cleanup page."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QHBoxLayout, QLabel, QTableWidgetItem

from ...core import cleanup, winapi
from ..widgets import (
    COLOR_BAD, COLOR_MUTED, COLOR_OK, COLOR_WARN, PageHeader, cell, confirm, info, make_button,
    make_table, set_rows, table_card,
)
from .base import BasePage


class CleanupPage(BasePage):
    title = "Очистка диска"

    def __init__(self, main):
        super().__init__(main)
        self._targets = cleanup.get_targets()
        self._scan_results: dict[str, dict] = {}
        self._checked: dict[str, bool] = {t.tid: t.recommended for t in self._targets}
        self._rendering = False
        self._pending_reload = False

        header = PageHeader(
            "Очистка диска",
            "Безопасное удаление временных файлов, кэшей, дампов и очистка корзины с предварительной оценкой объёма.",
        )
        self.scan_btn = make_button("Сканировать", "primary")
        self.scan_btn.clicked.connect(self._scan)
        header.actions.addWidget(self.scan_btn)
        self.lay.addWidget(header)

        if not winapi.is_admin():
            warn = QLabel("Часть категорий (Windows Temp, Prefetch, дампы, кэш обновлений) требует прав администратора — "
                          "без них файлы в защищённых папках не будут удалены.")
            warn.setObjectName("warningBanner")
            warn.setWordWrap(True)
            self.lay.addWidget(warn)

        self.banner = QLabel(
            "Нажмите «Сканировать», чтобы оценить объём. Очистка удаляет только содержимое перечисленных папок; "
            "занятые системой файлы пропускаются. Удаление файлов и очистка корзины необратимы."
        )
        self.banner.setObjectName("infoBanner")
        self.banner.setWordWrap(True)
        self.lay.addWidget(self.banner)

        bar = QHBoxLayout()
        bar.setSpacing(8)
        self.clean_btn = make_button("Очистить выбранное", "danger")
        self.clean_btn.clicked.connect(self._clean)
        self.clean_btn.setEnabled(False)
        bar.addWidget(self.clean_btn)
        self.all_btn = make_button("Выбрать всё", "ghost")
        self.all_btn.clicked.connect(lambda: self._set_all(True))
        bar.addWidget(self.all_btn)
        self.none_btn = make_button("Снять выбор", "ghost")
        self.none_btn.clicked.connect(lambda: self._set_all(False))
        bar.addWidget(self.none_btn)
        bar.addStretch(1)
        self.status = QLabel("")
        self.status.setObjectName("dim")
        bar.addWidget(self.status)
        self.lay.addLayout(bar)

        self.table = make_table(
            ["Категория", "Описание", "Размер", "Файлов"],
            stretch_col=1, widths={0: 310, 2: 120, 3: 90}, min_height=380,
        )
        self.table.itemChanged.connect(self._item_changed)
        self.lay.addWidget(table_card(self.table), 1)
        self._render()

    # ------------------------------------------------------------------
    def _render(self):
        self._rendering = True
        rows = []
        total = 0
        total_files = 0
        have_scan = bool(self._scan_results)
        for target in self._targets:
            stats = self._scan_results.get(target.tid)
            size_text = stats["size_text"] if stats else "—"
            files_text = str(stats["count"]) if stats else "—"
            desc = target.description
            if target.admin and not winapi.is_admin():
                desc += " (нужны права администратора)"
            rows.append(
                [
                    {"text": target.name, "color": "#ffffff", "data": target.tid, "check": self._checked[target.tid]},
                    cell(desc, COLOR_MUTED, tooltip=desc),
                    cell(size_text, COLOR_WARN if stats and stats["size"] > 0 else COLOR_MUTED,
                         tooltip="Размер содержимого, доступного для очистки"),
                    cell(files_text, COLOR_MUTED),
                ]
            )
            if stats and self._checked.get(target.tid):
                total += stats["size"]
                total_files += stats["count"]
        self.table.setUpdatesEnabled(False)
        self.table.clearContents()
        self.table.setRowCount(len(rows))
        for r, row in enumerate(rows):
            for c, spec in enumerate(row):
                item = QTableWidgetItem(spec.get("text", ""))
                if spec.get("color"):
                    item.setForeground(QColor(spec["color"]))
                if spec.get("tooltip"):
                    item.setToolTip(spec["tooltip"])
                if spec.get("data") is not None:
                    item.setData(Qt.UserRole, spec["data"])
                if c == 0:
                    item.setFlags(item.flags() | Qt.ItemIsUserCheckable)
                    item.setCheckState(Qt.Checked if spec.get("check") else Qt.Unchecked)
                self.table.setItem(r, c, item)
        self.table.setUpdatesEnabled(True)
        self._rendering = False
        if have_scan:
            self.status.setText(
                f"Выбрано к очистке: {winapi.format_bytes(total)} · файлов: {total_files}"
            )
        self.clean_btn.setEnabled(have_scan and total_files > 0 and not self._loading)

    def _item_changed(self, item: QTableWidgetItem):
        if self._rendering:
            return
        if item.column() != 0:
            return
        tid = item.data(Qt.UserRole)
        if tid in self._checked:
            self._checked[tid] = item.checkState() == Qt.Checked
            self._render()

    def _set_all(self, value: bool):
        for t in self._targets:
            self._checked[t.tid] = value
        self._render()

    def _selected_tids(self) -> list[str]:
        tids = [t.tid for t in self._targets if self._checked.get(t.tid)]
        if any(t.tid == "recycle" for t in self._targets if t.tid in tids):
            # recycle bin size is not always available with admin rights; keep it
            pass
        return tids

    # ------------------------------------------------------------------
    def _scan(self):
        if self._loading:
            return
        self.scan_btn.setEnabled(False)
        self.scan_btn.setText("Сканирование…")
        self.status.setText("Оценка объёма…")
        self.clean_btn.setEnabled(False)
        self.run(lambda: cleanup.scan_all(self._targets), on_done=self._scan_done,
                 on_error=self._scan_error, on_finished=self._scan_finish)

    def _scan_done(self, result: dict):
        self._scan_results = result
        total = sum(v["size"] for v in result.values())
        files = sum(v["count"] for v in result.values())
        self.banner.setText(
            f"Сканирование завершено: можно освободить до {winapi.format_bytes(total)} ({files} файлов). "
            "Отметьте нужные категории и нажмите «Очистить выбранное»."
        )
        self.banner.setObjectName("infoBanner")
        self._restyle(self.banner)
        self._render()

    def _scan_error(self, msg: str):
        self.status.setText(f"Ошибка сканирования: {msg[:80]}")
        self.notify(f"Ошибка сканирования: {msg}", "bad")

    def _scan_finish(self):
        self.scan_btn.setEnabled(True)
        self.scan_btn.setText("Сканировать")
        if self._pending_reload:
            self._pending_reload = False
            self._scan()
            return
        self._render()

    def _restyle(self, widget):
        widget.style().unpolish(widget)
        widget.style().polish(widget)

    # ------------------------------------------------------------------
    def _clean(self):
        if self._loading or not self._scan_results:
            return
        tids = self._selected_tids()
        if not tids:
            return
        selected_stats = [self._scan_results.get(tid) for tid in tids if self._scan_results.get(tid)]
        total_size = sum(s["size"] for s in selected_stats if s)
        total_files = sum(s["count"] for s in selected_stats if s)
        names = [t.name for t in self._targets if t.tid in tids]
        if self.main.config.get("confirm_actions", True):
            if not confirm(
                self, "Очистка диска",
                f"Очистить выбранные категории ({len(tids)} шт.)?",
                "Очистить", danger=True,
                detail=f"Будет удалено около {winapi.format_bytes(total_size)} ({total_files} файлов):\n"
                       + ", ".join(names)
                       + ".\n\nУдаление необратимо, занятые файлы будут пропущены.",
            ):
                return
        self.clean_btn.setEnabled(False)
        self.scan_btn.setEnabled(False)
        self.status.setText("Очистка…")
        self.run(lambda: cleanup.clean_selected(tids), on_done=self._clean_done,
                 on_error=lambda m: self.notify(f"Ошибка очистки: {m}", "bad"),
                 on_finished=self._clean_finish)

    def _clean_done(self, result: dict):
        freed = result.get("freed", 0)
        count = result.get("count", 0)
        errors = result.get("errors", 0)
        text = f"Очистка завершена: освобождено {winapi.format_bytes(freed)}, удалено файлов: {count}"
        if errors:
            text += f", пропущено (заняты или нет прав): {errors}"
        self.banner.setText(text + ".")
        self.banner.setObjectName("infoBanner" if not errors else "warningBanner")
        self._restyle(self.banner)
        self.notify(f"Освобождено {winapi.format_bytes(freed)}", "ok")
        self._pending_reload = True

    def _clean_finish(self):
        self.scan_btn.setEnabled(True)
        if self._pending_reload:
            self._pending_reload = False
            self._scan()
        else:
            self._render()

    def on_show(self):
        if self._loaded:
            return
        self._loaded = True
        self._scan()
