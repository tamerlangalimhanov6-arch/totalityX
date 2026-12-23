"""File scanner page: quick and full disk scans for malicious files (report-only)."""
from __future__ import annotations

import threading

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QCheckBox, QHBoxLayout, QLabel, QProgressBar, QTableWidgetItem

from ...core import config as config_mod
from ...core import scanner, signatures, winapi
from ..widgets import (
    COLOR_BAD, COLOR_MUTED, COLOR_OK, COLOR_WARN, PageHeader, StatCard, cell, make_button, make_table,
    set_rows, table_card,
)
from .base import BasePage

SEV_COLOR = {"high": COLOR_BAD, "medium": COLOR_WARN}
_MODE_RUNNING = {"quick": "Выполняется быстрое сканирование…", "full": "Выполняется полное сканирование…"}

_INITIAL_BANNER = (
    "Режим «только отчёт»: сканер не удаляет, не перемещает и не изменяет файлы — обнаружения выводятся "
    "в таблицу с путём и причиной. Нажмите «Быстрое сканирование» (системный диск, опасные расширения) "
    "или «Полное сканирование» (все локальные диски и все файлы)."
)
_MODE_HINT = (
    "Быстрое сканирование проверяет системный диск и файлы опасных типов: программы, скрипты, ярлыки, "
    "документы с макросами. Полное сканирование проверяет все локальные диски и все файлы. ZIP-архивы "
    "открываются в памяти без распаковки: в быстром режиме проверяются только опасные расширения внутри "
    "них, вложенность — до 2 уровней, действуют ограничения размера."
)


def _fmt_int(value: int) -> str:
    return f"{int(value):,}".replace(",", " ")


def _short_path(path: str, limit: int = 120) -> str:
    if len(path) <= limit:
        return path
    head = limit // 3
    tail = limit - head - 1
    return path[:head].rstrip() + "…" + path[-tail:].lstrip()


class ScannerPage(BasePage):
    title = "Сканер"
    # Emitted from the worker thread with snapshot dictionaries; queued to the UI thread.
    progress_changed = Signal(object)
    threat_found = Signal(object)

    def __init__(self, main):
        super().__init__(main)
        self._threats: list[dict] = []
        self._mode: str | None = None
        self._cancel: threading.Event | None = None
        self._stopping = False
        self.has_run = False
        self.last_result: dict = {}
        self.progress_changed.connect(self._on_progress)
        self.threat_found.connect(self._on_threat)

        header = PageHeader(
            "Сканер",
            "Поиск вредоносных и подозрительных файлов по встроенной базе сигнатур и эвристикам. "
            "Сканер только читает файлы — режим «только отчёт».",
        )
        self.quick_btn = make_button(
            "Быстрое сканирование", "primary",
            "Системный диск (обычно C:) и только файлы опасных типов: программы, скрипты, ярлыки, "
            "документы с макросами.",
        )
        self.quick_btn.clicked.connect(lambda: self.start_scan("quick"))
        header.actions.addWidget(self.quick_btn)
        self.full_btn = make_button(
            "Полное сканирование", "default",
            "Все локальные (фиксированные) диски и все файлы. Полное сканирование может занять много времени.",
        )
        self.full_btn.clicked.connect(lambda: self.start_scan("full"))
        header.actions.addWidget(self.full_btn)
        self.stop_btn = make_button("Остановить", "danger", "Остановить текущее сканирование и показать уже найденное.")
        self.stop_btn.clicked.connect(self._stop)
        self.stop_btn.setEnabled(False)
        header.actions.addWidget(self.stop_btn)
        self.lay.addWidget(header)

        self.banner = QLabel(_INITIAL_BANNER)
        self.banner.setObjectName("infoBanner")
        self.banner.setWordWrap(True)
        self.lay.addWidget(self.banner)

        if not winapi.is_admin():
            warn = QLabel(
                "Программа запущена без прав администратора: часть системных папок может быть недоступна для "
                "чтения — такие файлы пропускаются и учитываются как ошибки доступа."
            )
            warn.setObjectName("warningBanner")
            warn.setWordWrap(True)
            self.lay.addWidget(warn)

        cfg = getattr(main, "config", None)
        zip_default = bool(cfg.get("scan_zip", True)) if isinstance(cfg, dict) else True
        options = QHBoxLayout()
        options.setSpacing(10)
        self.zip_chk = QCheckBox("Проверять ZIP-архивы (без распаковки)")
        self.zip_chk.setChecked(zip_default)
        self.zip_chk.setToolTip(
            "ZIP-архивы читаются в памяти, файлы на диск не извлекаются. Быстрый режим проверяет внутри "
            "архивов только опасные расширения, полный — все файлы; вложенные ZIP — до 2 уровней."
        )
        self.zip_chk.toggled.connect(self._zip_toggled)
        options.addWidget(self.zip_chk)
        options.addStretch(1)
        self.file_btn = make_button(
            "Проверить файл…", "default",
            "Открыть раздел «Проверка файла»: подробный отчёт по одному файлу или папке (хэши, PE, подпись, ZIP, "
            "строки, VirusTotal).",
        )
        self.file_btn.clicked.connect(self._open_file_check)
        options.addWidget(self.file_btn)
        self.lay.addLayout(options)

        self.mode_label = QLabel(_MODE_HINT)
        self.mode_label.setObjectName("dim")
        self.mode_label.setWordWrap(True)
        self.lay.addWidget(self.mode_label)

        cards = QHBoxLayout()
        cards.setSpacing(14)
        self.c_files = StatCard("Проверено файлов", "—", "Проверка ещё не запускалась")
        self.c_threats = StatCard("Угрозы", "—", "Обнаружения с высокой опасностью")
        self.c_suspicious = StatCard("Подозрения", "—", "Эвристики и потенциально опасные файлы")
        self.c_archives = StatCard("Архивы", "—", "ZIP-архивы без распаковки")
        for card in (self.c_files, self.c_threats, self.c_suspicious, self.c_archives):
            card.bar.hide()
            cards.addWidget(card, 1)
        self.lay.addLayout(cards)
        self._reset_cards(zip_default, initial=True)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setFixedHeight(6)
        self.progress.hide()
        self.lay.addWidget(self.progress)

        self.status_label = QLabel("")
        self.status_label.setObjectName("dim")
        self.status_label.setWordWrap(True)
        self.status_label.hide()
        self.lay.addWidget(self.status_label)

        self.scope_label = QLabel("")
        self.scope_label.setObjectName("dim")
        self.scope_label.setWordWrap(True)
        self.scope_label.hide()
        self.lay.addWidget(self.scope_label)

        self.table = make_table(
            ["Уровень", "Обнаружение", "Расположение", "Причина"],
            stretch_col=2, widths={0: 100, 1: 225, 3: 310}, min_height=300,
        )
        self.table.itemSelectionChanged.connect(self._selection_changed)
        self.lay.addWidget(table_card(self.table), 1)

        self.detail_label = QLabel("")
        self.detail_label.setObjectName("dim")
        self.detail_label.setWordWrap(True)
        self.detail_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.detail_label.hide()
        self.lay.addWidget(self.detail_label)

        self.db_label = QLabel(
            signatures.db_summary() + " Встроенная база не обновляется из сети и не заменяет полноценный антивирус."
        )
        self.db_label.setObjectName("dim")
        self.db_label.setWordWrap(True)
        self.lay.addWidget(self.db_label)

    # ------------------------------------------------------------------
    # Cards and presentation helpers
    # ------------------------------------------------------------------
    def _reset_cards(self, zip_on: bool, initial: bool = False):
        files_hint = "Проверка ещё не запускалась" if initial else "Идёт сканирование…"
        self.c_files.set_value("—", files_hint, pill=("", "muted"))
        self.c_files.value.setStyleSheet("color: #ffffff;")
        self.c_threats.set_value("—", "Обнаружения с высокой опасностью", pill=("", "muted"))
        self.c_threats.value.setStyleSheet("color: #ffffff;")
        self.c_suspicious.set_value("—", "Эвристики и потенциально опасные файлы", pill=("", "muted"))
        self.c_suspicious.value.setStyleSheet("color: #ffffff;")
        self.c_archives.set_value(
            "—",
            "ZIP-архивы без распаковки" if zip_on else "Проверка ZIP-архивов отключена",
            pill=("", "muted"),
        )
        self.c_archives.value.setStyleSheet("color: #ffffff;")

    def _apply_progress_cards(self, snap: dict):
        files = int(snap.get("files_scanned", 0)) + int(snap.get("archive_entries_scanned", 0))
        entries = int(snap.get("archive_entries_scanned", 0))
        high = int(snap.get("threats_high", 0))
        medium = int(snap.get("threats_medium", 0))
        archives = int(snap.get("archives_scanned", 0))
        self.c_files.set_value(_fmt_int(files), f"Из них в ZIP-архивах: {_fmt_int(entries)}")
        self.c_files.value.setStyleSheet("color: #ffffff;")
        self.c_threats.set_value(_fmt_int(high), "Обнаружения с высокой опасностью")
        self.c_threats.value.setStyleSheet(f"color: {COLOR_BAD if high else COLOR_OK};")
        self.c_suspicious.set_value(_fmt_int(medium), "Эвристики и потенциально опасные файлы")
        self.c_suspicious.value.setStyleSheet(f"color: {COLOR_WARN if medium else COLOR_OK};")
        self.c_archives.set_value(
            _fmt_int(archives),
            "ZIP-архивы без распаковки" if snap.get("zip_enabled", True) else "Проверка ZIP-архивов отключена",
        )
        self.c_archives.value.setStyleSheet("color: #ffffff;")

    def _apply_final_cards(self, result: dict):
        files = int(result.get("files_scanned", 0))
        entries = int(result.get("archive_entries_scanned", 0))
        high = int(result.get("threats_high", 0))
        medium = int(result.get("threats_medium", 0))
        archives = int(result.get("archives_scanned", 0))
        zip_on = bool(result.get("zip_enabled", False))
        if zip_on:
            files_hint = f"Файлов на дисках: {_fmt_int(files)} · в ZIP-архивах: {_fmt_int(entries)}"
            arch_hint = f"ZIP-архивы без распаковки · ошибок: {_fmt_int(result.get('archives_with_errors', 0))}"
        else:
            files_hint = f"Файлов на дисках: {_fmt_int(files)} · ZIP-архивы не проверялись"
            arch_hint = "Проверка ZIP-архивов была отключена"
        self.c_files.set_value(_fmt_int(files + entries), files_hint, pill=("", "muted"))
        self.c_files.value.setStyleSheet("color: #ffffff;")
        self.c_threats.set_value(
            _fmt_int(high), "Обнаружения с высокой опасностью",
            pill=("обнаружены" if high else "не найдено", "bad" if high else "ok"),
        )
        self.c_threats.value.setStyleSheet(f"color: {COLOR_BAD if high else COLOR_OK};")
        self.c_suspicious.set_value(
            _fmt_int(medium), "Эвристики и потенциально опасные файлы",
            pill=("есть" if medium else "нет", "warn" if medium else "ok"),
        )
        self.c_suspicious.value.setStyleSheet(f"color: {COLOR_WARN if medium else COLOR_OK};")
        self.c_archives.set_value(_fmt_int(archives), arch_hint, pill=("", "muted"))
        self.c_archives.value.setStyleSheet("color: #ffffff;")

    def _scope_text(self, result: dict) -> str:
        files = int(result.get("files_scanned", 0))
        entries = int(result.get("archive_entries_scanned", 0))
        zip_on = bool(result.get("zip_enabled", False))
        parts: list[str] = []
        if zip_on:
            parts.append(f"файлов на дисках — {_fmt_int(files)}, записей в ZIP-архивах — {_fmt_int(entries)}, "
                         f"архивов — {_fmt_int(result.get('archives_scanned', 0))}")
        else:
            parts.append(f"файлов — {_fmt_int(files)} (ZIP-архивы не проверялись)")
        if result.get("files_skipped_filter"):
            parts.append(f"пропущено по фильтру быстрого режима — {_fmt_int(result['files_skipped_filter'])}")
        if result.get("files_skipped_size"):
            parts.append(f"файлов больше лимита 128 МБ — {_fmt_int(result['files_skipped_size'])}")
        if result.get("archive_entries_skipped"):
            parts.append(f"записей архивов пропущено (шифрование/лимиты) — {_fmt_int(result['archive_entries_skipped'])}")
        if result.get("errors"):
            parts.append(f"ошибок доступа и чтения — {_fmt_int(result['errors'])}")
        text = "Итог: " + "; ".join(parts) + "."
        duration = float(result.get("duration") or 0.0)
        if duration:
            text += f" Длительность: {duration:.1f}".replace(".", ",") + " с."
        if result.get("cancelled"):
            text += " Сканирование остановлено пользователем — результаты неполные."
        roots = result.get("roots") or []
        if roots:
            text += " Область: " + ", ".join(roots) + "."
        return text

    def _threat_row(self, threat: dict) -> list[dict]:
        sev = threat.get("severity", "medium")
        names = threat.get("names") or [threat.get("name", "")]
        reason = threat.get("reason", "")
        location = threat.get("location", "")
        tip_parts = [location]
        if len(names) > 1:
            tip_parts.append("Обнаружения: " + "; ".join(names))
        if threat.get("sha256"):
            tip_parts.append("SHA-256: " + threat["sha256"])
        tip = "\n".join(tip_parts)
        return [
            cell(threat.get("severity_ru") or scanner.SEVERITY_LABELS.get(sev, sev), SEV_COLOR.get(sev, COLOR_MUTED),
                 data=threat, bold=True),
            cell(threat.get("name", ""), "#ffffff", bold=True, tooltip="\n".join(names)),
            cell(location, "#ffffff", tooltip=tip),
            cell(reason, COLOR_MUTED, tooltip=reason),
        ]

    def _append_threat_row(self, threat: dict):
        specs = self._threat_row(threat)
        row = self.table.rowCount()
        self.table.insertRow(row)
        for col, spec in enumerate(specs):
            item = QTableWidgetItem(spec["text"])
            if spec.get("color"):
                item.setForeground(QColor(spec["color"]))
            if spec.get("bold"):
                font = item.font()
                font.setBold(True)
                item.setFont(font)
            if spec.get("data") is not None:
                item.setData(Qt.UserRole, spec["data"])
            if spec.get("tooltip"):
                item.setToolTip(spec["tooltip"])
            self.table.setItem(row, col, item)

    def _render_threats(self):
        set_rows(self.table, [self._threat_row(t) for t in self._threats])
        self._selection_changed()

    def _selected_threat(self) -> dict | None:
        row = self.table.currentRow()
        if row < 0:
            return None
        item = self.table.item(row, 0)
        return item.data(Qt.UserRole) if item else None

    def _selection_changed(self):
        threat = self._selected_threat()
        if threat is None:
            self.detail_label.hide()
            self.detail_label.setText("")
            return
        parts: list[str] = []
        if threat.get("container"):
            parts.append(f"Архив: {threat['container']}")
            if threat.get("entry"):
                parts.append(f"Запись: {threat['entry']}")
        else:
            parts.append(f"Путь: {threat.get('path') or threat.get('location', '')}")
        if threat.get("sha256"):
            parts.append(f"SHA-256: {threat['sha256']}")
        rules = threat.get("rules") or []
        if rules:
            parts.append("Правила: " + ", ".join(rules))
        names = threat.get("names") or []
        if len(names) > 1:
            parts.append("Обнаружения: " + "; ".join(names))
        self.detail_label.setText("   ·   ".join(parts))
        self.detail_label.show()

    def _restyle(self, widget):
        widget.style().unpolish(widget)
        widget.style().polish(widget)

    # ------------------------------------------------------------------
    # Scan lifecycle
    # ------------------------------------------------------------------
    def start_scan(self, mode: str = "quick", roots: list[str] | None = None):
        if mode not in scanner.MODES:
            raise ValueError(f"Неизвестный режим сканирования: {mode!r}")
        if self._loading:
            return
        zip_on = self.zip_chk.isChecked()
        self._mode = mode
        self._stopping = False
        self._threats = []
        self.last_result = {}
        self._cancel = threading.Event()
        cancel = self._cancel

        self.progress.setRange(0, 0)
        self.progress.show()
        self.status_label.setText("Подготовка к сканированию…")
        self.status_label.show()
        self.scope_label.hide()
        self.detail_label.hide()
        self.detail_label.setText("")
        set_rows(self.table, [])
        self._reset_cards(zip_on)
        self.banner.setText(f"{_MODE_RUNNING[mode]} 0 с")
        self.banner.setObjectName("infoBanner")
        self._restyle(self.banner)
        self._set_running_ui(True)

        def work():
            return scanner.scan(
                mode=mode, zip_enabled=zip_on, roots=roots,
                progress=self.progress_changed.emit, on_threat=self.threat_found.emit, cancel=cancel,
            )

        self.run(work, on_done=self._done, on_error=self._error, on_finished=self._finish)

    def _set_running_ui(self, running: bool):
        self.quick_btn.setEnabled(not running)
        self.full_btn.setEnabled(not running)
        self.stop_btn.setEnabled(running)
        self.stop_btn.setText("Остановить")
        self.zip_chk.setEnabled(not running)
        self.file_btn.setEnabled(not running)

    def _stop(self):
        if not self._loading or self._cancel is None:
            return
        self._stopping = True
        self._cancel.set()
        self.stop_btn.setEnabled(False)
        self.stop_btn.setText("Остановка…")
        self.banner.setText("Остановка сканирования…")
        self.banner.setObjectName("warningBanner")
        self._restyle(self.banner)

    def _on_progress(self, snap: dict):
        if not self._loading:
            return
        self._apply_progress_cards(snap)
        current = snap.get("current") or ""
        if current:
            self.status_label.setText(f"Текущий файл: {_short_path(current)}")
            self.status_label.show()
        if self._stopping:
            return
        mode = snap.get("mode") or self._mode or "quick"
        elapsed = float(snap.get("elapsed") or 0.0)
        checked = int(snap.get("files_scanned", 0)) + int(snap.get("archive_entries_scanned", 0))
        self.banner.setText(
            f"{_MODE_RUNNING.get(mode, 'Выполняется сканирование…')} {elapsed:.0f} с · проверено файлов: "
            f"{_fmt_int(checked)} · угроз: {int(snap.get('threats_high', 0))} · "
            f"подозрений: {int(snap.get('threats_medium', 0))}"
        )

    def _on_threat(self, threat: dict):
        if not self._loading:
            return
        self._threats.append(threat)
        self._append_threat_row(threat)

    def _error(self, message: str):
        self.banner.setText(f"Ошибка сканирования: {message}")
        self.banner.setObjectName("warningBanner")
        self._restyle(self.banner)
        self.c_files.set_value("—", "Сканирование не выполнено", pill=("", "muted"))
        self.notify(f"Ошибка сканирования: {message}", "bad")

    def _finish(self):
        self._set_running_ui(False)
        self.progress.hide()
        self.status_label.hide()
        self._stopping = False
        self._cancel = None

    def _done(self, result: dict):
        self.has_run = True
        self.last_result = result
        self._threats = list(result.get("threats") or [])
        self._render_threats()
        self._apply_final_cards(result)
        self.scope_label.setText(self._scope_text(result))
        self.scope_label.show()
        high = int(result.get("threats_high", 0))
        medium = int(result.get("threats_medium", 0))
        total = high + medium
        cancelled = bool(result.get("cancelled"))
        zip_note = "" if result.get("zip_enabled") else " ZIP-архивы не проверялись."
        if cancelled:
            self.banner.setText(
                f"Сканирование остановлено. Найдено угроз: {high}, подозрений: {medium}. "
                "Результаты неполные: просмотрена только часть файлов."
            )
            self.banner.setObjectName("warningBanner" if total else "infoBanner")
            self.notify(f"Сканирование остановлено: найдено {total}", "warn" if total else "info")
        elif total == 0:
            self.banner.setText(
                "Угроз и подозрений не найдено." + zip_note +
                " Сканер не заменяет полноценный антивирус с ежедневными обновлениями баз."
            )
            self.banner.setObjectName("infoBanner")
            self.notify("Сканирование завершено: ничего не найдено", "ok")
        else:
            self.banner.setText(
                f"Обнаружено угроз: {high}, подозрений: {medium}. Файлы не изменялись и не удалялись — "
                "проверьте обнаружения вручную, прежде чем открывать или запускать их." + zip_note
            )
            self.banner.setObjectName("warningBanner")
            self.notify(
                f"Сканирование завершено: найдено {total} ({high} угроз, {medium} подозрений)",
                "bad" if high else "warn",
            )
        self._restyle(self.banner)

    # ------------------------------------------------------------------
    def _zip_toggled(self, checked: bool):
        cfg = getattr(self.main, "config", None)
        if not isinstance(cfg, dict):
            return
        cfg["scan_zip"] = bool(checked)
        try:
            config_mod.save_config(cfg)
        except Exception:  # noqa: BLE001 - a failed settings save must not break scanning
            pass

    def _open_file_check(self):
        navigate = getattr(self.main, "navigate", None)
        if callable(navigate):
            navigate("filecheck")
        else:
            self.notify("Раздел «Проверка файла» недоступен", "bad")

    def shutdown(self, timeout_ms: int = 5000):
        """Cancel a running scan and wait for worker threads before the window closes."""
        self._stopping = True
        if self._cancel is not None:
            self._cancel.set()
        super().shutdown(timeout_ms)

    def on_show(self):
        # Never start a scan automatically: it can be long, and the user chooses the mode explicitly.
        self._loaded = True
