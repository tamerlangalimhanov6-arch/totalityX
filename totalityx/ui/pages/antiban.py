"""Anti-banner page: detect and close topmost full-screen windows (fake banners)."""
from __future__ import annotations

import os

from PySide6.QtWidgets import QHBoxLayout, QLabel

from ...core import taskmanager, winapi
from ..widgets import (
    COLOR_BAD, COLOR_MUTED, COLOR_OK, COLOR_WARN, PageHeader, cell, confirm, info, make_button, make_table,
    select_row_by_data, selected_data, set_rows, table_card,
)
from .base import BasePage


class AntiBannerPage(BasePage):
    title = "Анти-баннер"

    def __init__(self, main):
        super().__init__(main)
        self._windows: list[dict] = []
        self._pending_reload = False

        header = PageHeader(
            "Анти-баннер (AntiGDI)",
            "Поиск окон, закреплённых поверх всех и перекрывающих весь экран, — например, баннеров-вымогателей, "
            "блокирующих рабочий стол. Аналог AntiGDI из SimpleUnlocker.",
        )
        self.refresh_btn = make_button("Обновить", "primary")
        self.refresh_btn.clicked.connect(self._load)
        header.actions.addWidget(self.refresh_btn)
        self.lay.addWidget(header)

        banner = QLabel(
            "Программа перечисляет видимые topmost-окна, занимающие весь монитор. «Подозрительные» — окна процессов, "
            "не являющихся проводником или системной оболочкой. Завершение процесса необратимо; системные процессы "
            "завершить не удастся без прав и они могут быть защищены."
        )
        banner.setObjectName("infoBanner")
        banner.setWordWrap(True)
        self.lay.addWidget(banner)

        actions = QHBoxLayout()
        actions.setSpacing(8)
        self.kill_btn = make_button("Завершить процесс окна", "danger")
        self.kill_btn.clicked.connect(self._kill_selected)
        self.kill_all_btn = make_button("Закрыть все подозрительные", "danger")
        self.kill_all_btn.clicked.connect(self._kill_all_suspicious)
        actions.addWidget(self.kill_btn)
        actions.addWidget(self.kill_all_btn)
        actions.addStretch(1)
        self.status = QLabel("")
        self.status.setObjectName("dim")
        actions.addWidget(self.status)
        self.lay.addLayout(actions)

        self.table = make_table(
            ["Оценка", "Процесс", "PID", "Заголовок окна", "Класс окна", "Размер"],
            stretch_col=3, widths={0: 135, 1: 150, 2: 70, 4: 200, 5: 105}, min_height=360,
        )
        self.table.itemSelectionChanged.connect(self._update_buttons)
        self.lay.addWidget(table_card(self.table), 1)
        hint = QLabel("Если баннер не закрывается, попробуйте «Диспетчер задач» или перезагрузку в безопасном режиме.")
        hint.setObjectName("dim")
        self.lay.addWidget(hint)
        self._update_buttons()

    def _load(self):
        if self._loading:
            return
        self.refresh_btn.setEnabled(False)
        self.status.setText("Сканирование окон…")
        own_pid = os.getpid()

        def work():
            return [w for w in winapi.list_topmost_windows() if w.get("pid") != own_pid]

        self.run(work, on_done=self._done, on_error=self._error, on_finished=self._finish)
        self._update_buttons()

    def _done(self, windows: list[dict]):
        self._windows = windows
        sel = selected_data(self.table)
        sel_key = (sel.get("hwnd"), sel.get("pid")) if isinstance(sel, dict) else None
        rows = []
        for w in windows:
            if w.get("suspicious"):
                mark, color = "Подозрительное", COLOR_BAD
            elif (w.get("process") or "").lower() in ("explorer.exe", "dwm.exe"):
                mark, color = "Системное", COLOR_OK
            else:
                mark, color = "Обычное", COLOR_WARN
            proc = w.get("process") or f"PID {w['pid']}"
            rows.append(
                [
                    cell(mark, color, data=w, bold=w.get("suspicious", False)),
                    cell(proc, "#ffffff", bold=True),
                    cell(w.get("pid"), COLOR_MUTED),
                    cell(w.get("title") or "(без заголовка)", None, tooltip=w.get("title") or ""),
                    cell(w.get("class") or "", COLOR_MUTED, tooltip=w.get("class") or ""),
                    cell(f"{w.get('width', 0)}×{w.get('height', 0)}", COLOR_MUTED),
                ]
            )
        set_rows(self.table, rows)
        if sel_key:
            for r, w in enumerate(windows):
                if (w.get("hwnd"), w.get("pid")) == sel_key:
                    self.table.selectRow(r)
                    break
        suspicious = sum(1 for w in windows if w.get("suspicious"))
        self.status.setText(f"Окон поверх всех: {len(windows)} · подозрительных: {suspicious}")
        if not windows:
            self.status.setText("Полноэкранных topmost-окон не найдено — рабочий стол свободен")
        self._update_buttons()

    def _error(self, msg: str):
        self.status.setText(f"Ошибка: {msg[:80]}")
        self.notify(f"Не удалось перечислить окна: {msg}", "bad")

    def _finish(self):
        self.refresh_btn.setEnabled(True)
        self._update_buttons()
        if self._pending_reload:
            self._pending_reload = False
            self._load()

    def _selected_window(self) -> dict | None:
        data = selected_data(self.table)
        return data if isinstance(data, dict) else None

    def _update_buttons(self):
        w = self._selected_window()
        busy = self._loading
        self.kill_btn.setEnabled(w is not None and not busy and bool(w.get("pid")))
        suspicious = [x for x in self._windows if x.get("suspicious") and x.get("pid")]
        self.kill_all_btn.setEnabled(bool(suspicious) and not busy)

    def _kill_selected(self):
        w = self._selected_window()
        if not w or self._loading:
            return
        pid = w.get("pid")
        proc = w.get("process") or f"PID {pid}"
        detail = f"Окно: {w.get('title') or '(без заголовка)'}\nКласс: {w.get('class')}"
        if self.main.config.get("confirm_actions", True):
            if not confirm(self, "Завершение процесса", f"Завершить процесс «{proc}» (PID {pid}), "
                           "которому принадлежит это окно?", "Завершить процесс", danger=True, detail=detail):
                return
        self.kill_btn.setEnabled(False)

        def done(result):
            ok, msg = result
            self.notify(msg if ok else f"Не удалось: {msg}", "ok" if ok else "bad")
            self._pending_reload = True

        self.run(lambda: taskmanager.terminate_process(pid), on_done=done,
                 on_error=lambda m: self.notify(f"Ошибка: {m}", "bad"), on_finished=self._finish)
        self._update_buttons()

    def _kill_all_suspicious(self):
        windows = [w for w in self._windows if w.get("suspicious") and w.get("pid")]
        if not windows or self._loading:
            return
        pids = sorted({w["pid"] for w in windows})
        names = ", ".join(sorted({w.get("process") or f"PID {w['pid']}" for w in windows})[:8])
        if self.main.config.get("confirm_actions", True):
            if not confirm(
                self, "Закрытие подозрительных окон",
                f"Завершить все подозрительные процессы ({len(pids)} шт.)?",
                "Завершить все", danger=True,
                detail=f"Будут завершены процессы: {names}. Несохранённые данные этих программ будут потеряны.",
            ):
                return

        def work():
            results = []
            for pid in pids:
                ok, msg = taskmanager.terminate_process(pid)
                results.append((pid, ok, msg))
            return results

        def done(results):
            ok_count = sum(1 for _, ok, _ in results if ok)
            failed = [msg for _, ok, msg in results if not ok]
            self.notify(f"Завершено процессов: {ok_count} из {len(results)}",
                        "ok" if not failed else "warn")
            if failed:
                info(self, "Часть процессов не завершена", f"Завершено {ok_count} из {len(results)}.",
                     "\n".join(failed[:8]))
            self._pending_reload = True

        self.run(work, on_done=done, on_error=lambda m: self.notify(f"Ошибка: {m}", "bad"),
                 on_finished=self._finish)
        self._update_buttons()

    def on_show(self):
        if self._loaded:
            return
        self._loaded = True
        self._load()
