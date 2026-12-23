"""File / folder check page: VirusTotal-style deep report for one file or a folder."""
from __future__ import annotations

import os
import threading

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QFileDialog, QHBoxLayout, QLabel, QLineEdit, QPlainTextEdit, QProgressBar,
)

from ...core import config as config_mod
from ...core import filecheck, signatures, virustotal, winapi
from ..widgets import (
    COLOR_BAD, COLOR_MUTED, COLOR_OK, COLOR_WARN, Card, PageHeader, StatCard, cell, confirm, make_button,
    make_table, set_rows, table_card,
)
from .base import BasePage

_VERDICT_COLORS = {
    "clean": COLOR_OK, "suspicious": COLOR_WARN, "threat": COLOR_BAD, "error": COLOR_BAD,
    "cancelled": COLOR_WARN, "skipped": COLOR_MUTED,
}
_VERDICT_TONES = {
    "clean": "ok", "suspicious": "warn", "threat": "bad", "error": "bad", "cancelled": "warn", "skipped": "muted",
}
_VERDICT_PILLS = {
    "clean": "чисто", "suspicious": "внимание", "threat": "угроза", "error": "ошибка", "cancelled": "остановлено",
}
_VERDICT_TEXTS = {
    "clean": "Чисто", "suspicious": "Подозрительно", "threat": "Угроза", "error": "Ошибка", "cancelled": "Остановлено",
}

_INITIAL_BANNER = (
    "Глубокая проверка одного файла или папки встроенным офлайн-движком: хэши MD5/SHA-1/SHA-256, тип файла, "
    "PE-структура, упаковщики, импорты, ресурс версии, цифровая подпись, содержимое ZIP-архивов (в памяти, без "
    "распаковки), подозрительные строки и ссылки. Режим «только отчёт»: файлы не изменяются, не удаляются и не "
    "запускаются. При сохранённом ключе API в «Настройках» доступна дополнительная проверка через VirusTotal."
)

_REPORT_PLACEHOLDER = (
    "Здесь появится максимально подробный отчёт: вердикт и обнаружения с причинами, хэши MD5 / SHA-1 / SHA-256, "
    "тип файла, PE-заголовок и секции, упаковщики, импорты, ресурс версии, цифровая подпись, содержимое ZIP-архивов, "
    "первые байты и подозрительные строки. Для папки в таблице выше можно выбрать файл и посмотреть его отчёт."
)


def _fmt_int(value: int) -> str:
    return f"{int(value):,}".replace(",", " ")


def _short_path(path: str, limit: int = 120) -> str:
    if len(path) <= limit:
        return path
    head = limit // 3
    tail = limit - head - 1
    return path[:head].rstrip() + "…" + path[-tail:].lstrip()


def _short_size(value: int) -> str:
    n = int(value or 0)
    if n < 1024:
        return f"{n} Б"
    val = float(n)
    for unit in ("КБ", "МБ", "ГБ", "ТБ"):
        val /= 1024.0
        if val < 1024.0 or unit == "ТБ":
            return f"{val:.1f} {unit}".replace(".", ",")
    return f"{n} Б"  # pragma: no cover


class _PathEdit(QLineEdit):
    """Path field that accepts a dragged file or folder."""

    fileDropped = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAcceptDrops(True)

    @staticmethod
    def _first_local(event) -> str:
        mime = event.mimeData()
        if mime is None or not mime.hasUrls():
            return ""
        for url in mime.urls():
            if url.isLocalFile():
                path = url.toLocalFile()
                if path:
                    return path
        return ""

    @staticmethod
    def _rejects_urls(event) -> bool:
        """True when the drag carries URLs (e.g. a browser link) but none of them is a local file."""
        mime = event.mimeData()
        return bool(mime is not None and mime.hasUrls() and not _PathEdit._first_local(event))

    def dragEnterEvent(self, event):  # noqa: N802 - Qt API
        if self._first_local(event):
            event.acceptProposedAction()
        elif self._rejects_urls(event):
            event.ignore()
        else:
            super().dragEnterEvent(event)

    def dragMoveEvent(self, event):  # noqa: N802 - Qt API
        if self._first_local(event):
            event.acceptProposedAction()
        elif self._rejects_urls(event):
            event.ignore()
        else:
            super().dragMoveEvent(event)

    def dropEvent(self, event):  # noqa: N802 - Qt API
        path = self._first_local(event)
        if path:
            event.acceptProposedAction()
            self.fileDropped.emit(path)
        elif self._rejects_urls(event):
            event.ignore()
        else:
            super().dropEvent(event)


class FileCheckPage(BasePage):
    title = "Проверка файла"
    # Emitted from the worker thread with snapshot dictionaries; queued to the UI thread.
    progress_changed = Signal(object)

    def __init__(self, main):
        super().__init__(main)
        self._cancel: threading.Event | None = None
        self._stopping = False
        self._task: str | None = None  # "check" | "vt" | None
        self._vt_note = ""
        self._pending_upload = False
        self.has_run = False
        self.last_result: dict = {}
        self.vt_report: dict | None = None
        self.progress_changed.connect(self._on_progress)

        header = PageHeader(
            "Проверка файла",
            "Глубокий отчёт по одному файлу или папке: встроенный офлайн-движок, структура PE, цифровая подпись, "
            "ZIP-архивы и строки. Дополнительно — VirusTotal, если в «Настройках» задан ключ API.",
        )
        self.check_btn = make_button(
            "Проверить", "primary", "Запустить глубокую проверку файла или папки, указанных в поле пути.", )
        self.check_btn.clicked.connect(self.start_check)
        header.actions.addWidget(self.check_btn)
        self.stop_btn = make_button("Остановить", "danger", "Остановить текущую проверку или запрос к VirusTotal.")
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
                "Программа запущена без прав администратора: часть файлов и папок может быть недоступна для чтения — "
                "они будут отмечены как ошибки, остальные файлы проверяются как обычно."
            )
            warn.setObjectName("warningBanner")
            warn.setWordWrap(True)
            self.lay.addWidget(warn)

        # ----------------------- target -----------------------
        target_card = Card(
            "Объект проверки",
            "Введите путь или выберите файл / папку; файл или папку можно перетащить в поле пути. Папка проверяется "
            f"рекурсивно — все файлы в ней и во вложенных папках (до {filecheck.MAX_FOLDER_FILES} файлов).",
        )
        path_row = QHBoxLayout()
        path_row.setSpacing(8)
        self.path_edit = _PathEdit()
        self.path_edit.setPlaceholderText(r"Путь к файлу или папке, например C:\Users\…\file.exe")
        self.path_edit.setClearButtonEnabled(True)
        self.path_edit.setMinimumHeight(36)
        self.path_edit.setToolTip("Полный путь к проверяемому файлу или папке. Можно перетащить файл или папку в поле.")
        self.path_edit.returnPressed.connect(self.start_check)
        self.path_edit.fileDropped.connect(self.set_path)
        self.path_edit.textChanged.connect(self._path_changed)
        path_row.addWidget(self.path_edit, 1)
        self.pick_file_btn = make_button("Выбрать файл…", "default", "Выбрать один файл для глубокой проверки.")
        self.pick_file_btn.clicked.connect(self._pick_file)
        path_row.addWidget(self.pick_file_btn)
        self.pick_folder_btn = make_button(
            "Выбрать папку…", "default", "Выбрать папку: будут проверены все файлы в ней и во вложенных папках.",
        )
        self.pick_folder_btn.clicked.connect(self._pick_folder)
        path_row.addWidget(self.pick_folder_btn)
        target_card.add_layout(path_row)

        options = QHBoxLayout()
        options.setSpacing(10)
        cfg = getattr(main, "config", None)
        zip_default = bool(cfg.get("scan_zip", True)) if isinstance(cfg, dict) else True
        self.zip_chk = QCheckBox("Проверять ZIP-архивы (без распаковки)")
        self.zip_chk.setChecked(zip_default)
        self.zip_chk.setToolTip(
            "ZIP-архивы (а также документы Office/ODF/JAR, являющиеся ZIP-контейнерами) читаются в памяти без "
            "извлечения на диск; вложенные ZIP — до 2 уровней, действуют лимиты размера и числа записей."
        )
        self.zip_chk.toggled.connect(self._zip_toggled)
        options.addWidget(self.zip_chk)
        options.addStretch(1)
        hint = QLabel("Чтение — только в памяти, без распаковки на диск")
        hint.setObjectName("dim")
        options.addWidget(hint)
        target_card.add_layout(options)
        self.lay.addWidget(target_card)

        # ----------------------- cards -----------------------
        cards = QHBoxLayout()
        cards.setSpacing(14)
        self.c_verdict = StatCard("Вердикт", "—", "Проверка ещё не запускалась")
        self.c_detections = StatCard("Обнаружения", "—", "Срабатывания движка и эвристик")
        self.c_files = StatCard("Проверено файлов", "—", "Файл или папка")
        self.c_zip = StatCard("ZIP-архив", "—", "Архивы без распаковки")
        self.c_vt = StatCard("VirusTotal", "—", "Необязательная проверка онлайн")
        for card in (self.c_verdict, self.c_detections, self.c_files, self.c_zip, self.c_vt):
            card.bar.hide()
            cards.addWidget(card, 1)
        self.lay.addLayout(cards)

        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setFixedHeight(6)
        self.progress.hide()
        self.lay.addWidget(self.progress)

        self.status_label = QLabel("")
        self.status_label.setObjectName("dim")
        self.status_label.setWordWrap(True)
        self.status_label.hide()
        self.lay.addWidget(self.status_label)

        # ----------------------- VirusTotal -----------------------
        self.vt_card = Card("VirusTotal (необязательно)")
        vt_row = QHBoxLayout()
        vt_row.setSpacing(8)
        self.vt_btn = make_button(
            "Проверить в VirusTotal", "default",
            "Найти файл в базе VirusTotal по SHA-256 (файл не передаётся в интернет). Если файла нет — будет "
            "предложено загрузить его с вашего подтверждения.",
        )
        self.vt_btn.clicked.connect(self.check_virustotal)
        vt_row.addWidget(self.vt_btn)
        self.vt_open_btn = make_button(
            "Открыть на VirusTotal", "ghost",
            "Открыть страницу файла на virustotal.com в браузере (в адресе страницы передаётся только SHA-256).",
        )
        self.vt_open_btn.clicked.connect(self.open_virustotal_page)
        vt_row.addWidget(self.vt_open_btn)
        vt_row.addStretch(1)
        self.vt_card.add_layout(vt_row)
        self.vt_status_label = QLabel("")
        self.vt_status_label.setObjectName("dim")
        self.vt_status_label.setWordWrap(True)
        self.vt_status_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.vt_card.add(self.vt_status_label)
        self.lay.addWidget(self.vt_card)

        # ----------------------- results -----------------------
        self.files_table = make_table(
            ["Вердикт", "Файл", "Тип", "Размер", "Обнаружения"],
            stretch_col=1, widths={0: 130, 2: 230, 3: 150, 4: 290}, min_height=240,
        )
        self.files_table.itemSelectionChanged.connect(self._file_selected)
        self.files_card = table_card(self.files_table)
        self.files_card.hide()
        self.lay.addWidget(self.files_card)

        report_row = QHBoxLayout()
        report_row.setSpacing(8)
        report_title = QLabel("Подробный отчёт")
        report_title.setObjectName("sectionTitle")
        report_row.addWidget(report_title)
        report_row.addStretch(1)
        self.copy_btn = make_button("Копировать отчёт", "ghost", "Скопировать текстовый отчёт в буфер обмена.")
        self.copy_btn.clicked.connect(self.copy_report)
        self.copy_btn.setEnabled(False)
        report_row.addWidget(self.copy_btn)
        self.save_btn = make_button("Сохранить отчёт…", "ghost", "Сохранить отчёт в файл: текст (.txt) или JSON (.json).")
        self.save_btn.clicked.connect(self.save_report)
        self.save_btn.setEnabled(False)
        report_row.addWidget(self.save_btn)
        self.show_btn = make_button("Показать в папке", "ghost", "Открыть проводник с проверяемым файлом или папкой.")
        self.show_btn.clicked.connect(self.show_in_folder)
        self.show_btn.setEnabled(False)
        report_row.addWidget(self.show_btn)
        self.lay.addLayout(report_row)

        self.report_view = QPlainTextEdit()
        self.report_view.setReadOnly(True)
        self.report_view.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.report_view.setMinimumHeight(420)
        self.report_view.setPlaceholderText(_REPORT_PLACEHOLDER)
        self.lay.addWidget(self.report_view, 1)

        self.db_label = QLabel(
            signatures.db_summary() + " Встроенная база не обновляется из сети и не заменяет полноценный антивирус. "
            "Проверка выполняется в режиме «только чтение»: файлы не изменяются, не удаляются и не запускаются."
        )
        self.db_label.setObjectName("dim")
        self.db_label.setWordWrap(True)
        self.lay.addWidget(self.db_label)

        self._refresh_vt_ui()

    # ------------------------------------------------------------------
    # Small UI helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _restyle(widget):
        widget.style().unpolish(widget)
        widget.style().polish(widget)

    def _info_banner(self, text: str):
        self.banner.setText(text)
        self.banner.setObjectName("infoBanner")
        self._restyle(self.banner)

    def _warning_banner(self, text: str):
        self.banner.setText(text)
        self.banner.setObjectName("warningBanner")
        self._restyle(self.banner)

    def _api_key(self) -> str:
        cfg = getattr(self.main, "config", None)
        if not isinstance(cfg, dict):
            return ""
        return virustotal.normalize_api_key(cfg.get("virustotal_api_key"))

    def _current_file_report(self) -> dict | None:
        """Return the last single-file report if the path field still points at that file."""
        result = self.last_result
        if not isinstance(result, dict) or result.get("kind") != filecheck.KIND_FILE:
            return None
        checked = str(result.get("path") or "")
        typed = self.path_edit.text().strip().strip('"').strip()
        if not typed or not checked:
            return None
        try:
            if os.path.normcase(os.path.abspath(os.path.expandvars(os.path.expanduser(typed)))) != \
                    os.path.normcase(os.path.abspath(checked)):
                return None
        except (OSError, ValueError):
            return None
        return result

    def _current_vt(self) -> dict | None:
        if self.vt_report is not None and self._current_file_report() is not None:
            return self.vt_report
        return None

    def _start_dir(self) -> str:
        text = self.path_edit.text().strip().strip('"').strip()
        candidates: list[str] = []
        if text:
            expanded = os.path.expandvars(os.path.expanduser(text))
            candidates.append(expanded)
            parent = os.path.dirname(expanded.rstrip("\\/"))
            if parent:
                candidates.append(parent)
        for candidate in candidates:
            if candidate and os.path.isdir(candidate):
                return candidate
        home = os.path.expanduser("~")
        return home if os.path.isdir(home) else os.getcwd()

    # ------------------------------------------------------------------
    # Choosing what to check
    # ------------------------------------------------------------------
    def set_path(self, path: str):
        text = str(path or "").strip().strip('"').strip()
        if not text:
            return
        self.path_edit.setText(os.path.normpath(text))

    def _path_changed(self, _text: str):
        if not self._loading and self._vt_note:
            self._vt_note = ""
        self._refresh_vt_ui()

    def _pick_file(self):
        path, _selected_filter = QFileDialog.getOpenFileName(
            self, "Выбрать файл для проверки", self._start_dir(),
            "Все файлы (*.*);;Программы и библиотеки (*.exe *.dll *.sys *.scr *.com);;"
            "Скрипты (*.ps1 *.bat *.cmd *.vbs *.js *.hta *.wsf);;Архивы (*.zip *.rar *.7z *.gz);;"
            "Документы (*.docx *.xlsx *.pdf)",
        )
        if path:
            self.set_path(path)

    def _pick_folder(self):
        path = QFileDialog.getExistingDirectory(self, "Выбрать папку для проверки", self._start_dir())
        if path:
            self.set_path(path)

    def _zip_toggled(self, checked: bool):
        cfg = getattr(self.main, "config", None)
        if not isinstance(cfg, dict):
            return
        cfg["scan_zip"] = bool(checked)
        try:
            config_mod.save_config(cfg)
        except Exception:  # noqa: BLE001 - a failed settings save must not break checking
            pass

    # ------------------------------------------------------------------
    # Running state
    # ------------------------------------------------------------------
    def _reset_cards(self, running: bool = False):
        verdict_value = "…" if running else "—"
        verdict_hint = "Идёт проверка…" if running else "Проверка ещё не запускалась"
        self.c_verdict.set_value(verdict_value, verdict_hint, pill=("", "muted"))
        self.c_verdict.value.setStyleSheet("color: #ffffff;")
        self.c_detections.set_value("—", "Срабатывания движка и эвристик", pill=("", "muted"))
        self.c_detections.value.setStyleSheet("color: #ffffff;")
        self.c_files.set_value("—", "Файл или папка", pill=("", "muted"))
        self.c_files.value.setStyleSheet("color: #ffffff;")
        self.c_zip.set_value("—", "Архивы без распаковки", pill=("", "muted"))
        self.c_zip.value.setStyleSheet("color: #ffffff;")
        self.c_vt.set_value("—", "Необязательная проверка онлайн", pill=("", "muted"))
        self.c_vt.value.setStyleSheet("color: #ffffff;")

    def _set_running_ui(self, running: bool):
        self.check_btn.setEnabled(not running)
        self.pick_file_btn.setEnabled(not running)
        self.pick_folder_btn.setEnabled(not running)
        self.path_edit.setEnabled(not running)
        self.zip_chk.setEnabled(not running)
        self.stop_btn.setEnabled(running)
        self.stop_btn.setText("Остановить")
        self.copy_btn.setEnabled(bool(self.last_result) and not running)
        self.save_btn.setEnabled(bool(self.last_result) and not running)
        self.show_btn.setEnabled(bool(self.last_result) and not running)
        self._refresh_vt_ui()

    def _stop(self):
        if not self._loading or self._cancel is None:
            return
        self._stopping = True
        self._pending_upload = False
        self._cancel.set()
        self.stop_btn.setEnabled(False)
        self.stop_btn.setText("Остановка…")
        self._warning_banner(
            "Остановка запроса к VirusTotal…" if self._task == "vt" else "Остановка проверки…"
        )

    # ------------------------------------------------------------------
    # Check lifecycle
    # ------------------------------------------------------------------
    def start_check(self):
        if self._loading or self._task is not None:
            return
        raw = self.path_edit.text().strip().strip('"').strip()
        if not raw:
            self._warning_banner(
                "Укажите путь к файлу или папке: введите его в поле или нажмите «Выбрать файл…» / «Выбрать папку…»."
            )
            self.notify("Укажите путь к файлу или папке", "warn")
            return
        path = os.path.abspath(os.path.expandvars(os.path.expanduser(raw)))
        if not os.path.exists(path):
            self._warning_banner(f"Файл или папка не найдены: {path}")
            self.notify("Указанный путь не найден", "bad")
            return

        zip_on = self.zip_chk.isChecked()
        self._task = "check"
        self._stopping = False
        self._pending_upload = False
        self._vt_note = ""
        self._cancel = threading.Event()
        cancel = self._cancel
        self.last_result = {}
        self.vt_report = None
        self.has_run = False
        if os.path.normcase(self.path_edit.text().strip()) != os.path.normcase(path):
            self.path_edit.setText(path)
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.show()
        self.status_label.setText("Подготовка к проверке…")
        self.status_label.show()
        self._info_banner("Выполняется проверка…")
        set_rows(self.files_table, [])
        self.files_card.hide()
        self.report_view.clear()
        self.report_view.setPlaceholderText("Идёт проверка… Подробный отчёт появится после её завершения.")
        self._reset_cards(running=True)
        self._set_running_ui(True)

        def work():
            return filecheck.check_path(
                path, zip_enabled=zip_on, progress=self.progress_changed.emit, cancel=cancel,
            )

        self.run(work, on_done=self._done, on_error=self._error, on_finished=self._finish)
        self._refresh_vt_ui()

    def _on_progress(self, snap: dict):
        if self._task is None or not isinstance(snap, dict):
            return
        phase = snap.get("phase")
        if phase == "vt":
            if self._task != "vt" or self._stopping:
                return
            self._on_vt_progress(snap)
            return
        if self._task != "check" or self._stopping:
            return
        is_folder_progress = phase == "folder" or (
            phase == "done" and "files_total" in snap and "files_checked" in snap
        )
        raw_pct = snap.get("percent") if is_folder_progress else snap.get("file_percent")
        percent = float(raw_pct or 0.0)
        if self.progress.maximum() != 100:
            self.progress.setRange(0, 100)
        self.progress.setValue(max(0, min(100, int(percent))))
        stage = str(snap.get("stage") or "")
        current = str(snap.get("current") or "")
        if is_folder_progress:
            total = int(snap.get("files_total") or 0)
            checked = int(snap.get("files_checked") or 0)
            if stage == "Готово":
                self.banner.setText(f"Проверка папки завершена: обработано файлов {checked} из {total}…")
            elif stage == "Подготовка списка файлов…":
                self.banner.setText("Подготовка списка файлов…")
                self.status_label.setText(f"Папка: {_short_path(current)}")
            else:
                self.banner.setText(
                    f"Проверка папки… {percent:.0f}% · файлов проверено: {checked} из {total} · текущий: "
                    f"{snap.get('name') or ''}"
                )
                number = min(total, checked + 1) if total else 0
                self.status_label.setText(f"{stage} · файл {number} из {total} · {_short_path(current)}")
            self.c_files.set_value(_fmt_int(checked), f"из {_fmt_int(total)} · идёт проверка…")
            self.c_verdict.set_value("…", f"Проверка папки: {checked} из {total}", pill=("", "muted"))
            return
        # Single file progress
        name = str(snap.get("name") or "")
        done = int(snap.get("bytes_done") or 0)
        total_bytes = int(snap.get("bytes_total") or 0)
        self.banner.setText(f"Проверка файла… {percent:.0f}% · {stage}")
        detail = f"{stage} · {name}"
        if total_bytes:
            detail += f" · прочитано {_short_size(done)} из {_short_size(total_bytes)}"
        self.status_label.setText(detail)
        self.c_verdict.set_value("…", stage, pill=("", "muted"))
        self.c_files.set_value("1", f"Прочитано: {percent:.0f}%")

    def _on_vt_progress(self, snap: dict):
        stage = snap.get("stage")
        if stage == "upload":
            total = int(snap.get("total") or 0)
            sent = int(snap.get("sent") or 0)
            pct = (sent / total * 100.0) if total else 0.0
            self.progress.setRange(0, 100)
            self.progress.setValue(max(0, min(100, int(pct))))
            self.banner.setText(
                f"Загрузка файла в VirusTotal… {pct:.0f}% ({_short_size(sent)} из {_short_size(total)})"
            )
            self.status_label.setText("Отправка содержимого файла в VirusTotal…")
        else:
            if self.progress.maximum() != 0:
                self.progress.setRange(0, 0)
            elapsed = float(snap.get("elapsed") or 0.0)
            polls = int(snap.get("polls") or 0)
            self.banner.setText(f"VirusTotal анализирует файл… прошло {elapsed:.0f} с · опрос {polls}")
            self.status_label.setText("Ожидание завершения анализа в VirusTotal… (обычно 15–60 секунд)")

    # ------------------------------------------------------------------
    # Check results
    # ------------------------------------------------------------------
    def _error(self, message: str):
        self.report_view.setPlaceholderText(_REPORT_PLACEHOLDER)
        self._warning_banner(f"Ошибка проверки: {message}")
        self.c_verdict.set_value("—", "Проверка не выполнена", pill=("ошибка", "bad"))
        self.c_files.set_value("—", "Проверка не выполнена", pill=("", "muted"))
        self.copy_btn.setEnabled(False)
        self.save_btn.setEnabled(False)
        self.show_btn.setEnabled(False)
        self.notify(f"Ошибка проверки: {message}", "bad")

    def _finish(self):
        self._set_running_ui(False)
        self.progress.hide()
        self.status_label.hide()
        self._stopping = False
        self._cancel = None
        self._task = None
        self._refresh_vt_ui()

    def _done(self, result: dict):
        if not isinstance(result, dict):
            return
        self.has_run = True
        self.last_result = result
        is_folder = (result.get("kind") or filecheck.KIND_FILE) == filecheck.KIND_FOLDER
        self._apply_final_cards(result, is_folder)
        self._render_result(result, is_folder)
        self.progress.setValue(100)
        self._result_banner(result, is_folder)
        self.copy_btn.setEnabled(True)
        self.save_btn.setEnabled(True)
        self.show_btn.setEnabled(True)
        self._refresh_vt_ui()

    def _apply_final_cards(self, result: dict, is_folder: bool):
        verdict = result.get("verdict") or "clean"
        color = _VERDICT_COLORS.get(verdict, COLOR_MUTED)
        tone = _VERDICT_TONES.get(verdict, "muted")
        pill = _VERDICT_PILLS.get(verdict, "")
        verdict_text = _VERDICT_TEXTS.get(verdict, str(verdict))
        detections = list(result.get("detections") or [])
        count = len(detections)

        # --- verdict
        if is_folder:
            v_hint = (
                f"Угроз: {result.get('threats', 0)} · подозрительных файлов: {result.get('suspicious', 0)} · "
                f"ошибок: {result.get('errors', 0)}"
            )
        elif verdict == "error":
            v_hint = f"Ошибка: {result.get('error') or 'неизвестная ошибка'}"
        elif verdict == "cancelled":
            v_hint = "Проверка остановлена — отчёт неполный"
        elif verdict in ("threat", "suspicious"):
            names = [d.get("name", "") for d in detections if d.get("name")]
            v_hint = "Обнаружения: " + "; ".join(dict.fromkeys(names))[:180] if names else "Есть срабатывания"
        else:
            v_hint = f"Встроенная база {signatures.DB_VERSION} и эвристики: совпадений нет"
        self.c_verdict.set_value(verdict_text, v_hint, pill=(pill, tone))
        self.c_verdict.value.setStyleSheet(f"color: {color};")

        # --- detections
        high = any(d.get("severity") == "high" for d in detections)
        if is_folder:
            high = high or bool(result.get("threats"))
            d_hint = (
                f"Угроз: {result.get('threats', 0)} · подозрительных файлов: {result.get('suspicious', 0)} · "
                f"срабатываний: {_fmt_int(count)}"
            )
        else:
            zip_info = result.get("zip")
            zip_det = len(zip_info.get("detections") or []) if isinstance(zip_info, dict) else 0
            d_hint = "Срабатывания движка, эвристик" + (f" и записей ZIP: {zip_det}" if zip_det else " и записей ZIP")
        if count:
            dcolor = COLOR_BAD if high else COLOR_WARN
            dtone = "bad" if high else "warn"
            dpill = "угроза" if high else "внимание"
        else:
            dcolor, dtone, dpill = COLOR_OK, "ok", "нет"
        self.c_detections.set_value(_fmt_int(count), d_hint, pill=(dpill, dtone))
        self.c_detections.value.setStyleSheet(f"color: {dcolor};")

        # --- files
        if is_folder:
            checked = int(result.get("files_checked") or 0)
            total = int(result.get("files_total") or 0)
            f_hint = f"из {_fmt_int(total)} найденных · ошибок: {_fmt_int(result.get('errors', 0))}"
            if result.get("cancelled"):
                f_hint += " · остановлено"
            self.c_files.set_value(_fmt_int(checked), f_hint, pill=("", "muted"))
            self.c_files.value.setStyleSheet("color: #ffffff;")
        else:
            has_data = bool((result.get("hashes") or {}).get("sha256"))
            info = result.get("type") or {}
            if has_data:
                f_hint = f"{result.get('size_human') or ''} · {info.get('label', '')}".strip(" ·")
            else:
                f_hint = str(result.get("error") or "Файл не прочитан")
            self.c_files.set_value("1" if has_data else "0", f_hint, pill=("только чтение", "muted"))
            self.c_files.value.setStyleSheet("color: #ffffff;")

        # --- ZIP
        zip_color = "#ffffff"
        if is_folder:
            zip_reports = [r for r in (result.get("files") or []) if isinstance(r.get("zip"), dict)]
            if zip_reports:
                entries = sum(int((r.get("zip") or {}).get("scanned") or 0) for r in zip_reports)
                self.c_zip.set_value(
                    _fmt_int(entries),
                    f"ZIP-архивов: {len(zip_reports)} · проанализировано записей (без распаковки)",
                    pill=("проверены", "info"),
                )
            elif result.get("zip_enabled", True):
                self.c_zip.set_value("—", "В проверенных файлах ZIP-архивов нет", pill=("", "muted"))
            else:
                self.c_zip.set_value("—", "Проверка ZIP-архивов была отключена", pill=("", "muted"))
        else:
            zip_info = result.get("zip")
            if isinstance(zip_info, dict):
                if zip_info.get("valid"):
                    threats = int(zip_info.get("threats") or 0)
                    susp = int(zip_info.get("suspicious") or 0)
                    z_hint = (
                        f"Файлов в архиве: {_fmt_int(zip_info.get('files', 0))} · проанализировано: "
                        f"{_fmt_int(zip_info.get('scanned', 0))} · пропущено: {_fmt_int(zip_info.get('skipped', 0))}"
                    )
                    if threats or susp:
                        z_hint += f" · угроз: {threats}, подозрений: {susp}"
                    self.c_zip.set_value(
                        _fmt_int(zip_info.get("scanned", 0)), z_hint,
                        pill=("угроза" if threats else ("внимание" if susp else "чисто"),
                              "bad" if threats else ("warn" if susp else "ok")),
                    )
                    zip_color = COLOR_BAD if threats else (COLOR_WARN if susp else COLOR_OK)
                else:
                    self.c_zip.set_value(
                        "—", f"Архив не открыт: {zip_info.get('error') or 'неизвестная ошибка'}", pill=("ошибка", "warn"),
                    )
                    zip_color = COLOR_WARN
            elif (result.get("type") or {}).get("is_zip"):
                self.c_zip.set_value("—", "Проверка ZIP-архивов отключена", pill=("", "muted"))
            else:
                self.c_zip.set_value("—", "Файл не является ZIP-архивом", pill=("", "muted"))
        self.c_zip.value.setStyleSheet(f"color: {zip_color};")

    def _file_row(self, rep: dict, folder_result: dict) -> list[dict]:
        verdict = rep.get("verdict") or "clean"
        color = _VERDICT_COLORS.get(verdict, COLOR_MUTED)
        rel = str(rep.get("name") or "")
        try:
            rel = os.path.relpath(str(rep.get("path") or ""), str(folder_result.get("path") or ""))
        except (ValueError, OSError):
            pass
        info = rep.get("type") or {}
        det_names = list(dict.fromkeys(d.get("name", "") for d in (rep.get("detections") or []) if d.get("name")))
        det_text = "; ".join(det_names)
        if not det_text:
            det_text = "—" if not rep.get("error") else str(rep.get("error"))
        if det_names:
            det_color = COLOR_BAD if verdict == "threat" else COLOR_WARN
        elif rep.get("error"):
            det_color = COLOR_BAD
        else:
            det_color = COLOR_MUTED
        return [
            cell(rep.get("verdict_ru") or _VERDICT_TEXTS.get(verdict, verdict), color, data=rep, bold=True),
            cell(rel, "#ffffff", tooltip=str(rep.get("path") or "")),
            cell(info.get("label", ""), COLOR_MUTED, tooltip=info.get("label", "")),
            cell(rep.get("size_human") or "", COLOR_MUTED),
            cell(det_text, det_color, tooltip=det_text),
        ]

    def _render_result(self, result: dict, is_folder: bool):
        self.report_view.setPlaceholderText("")
        if not is_folder:
            self.files_card.hide()
            set_rows(self.files_table, [])
            self.report_view.setPlainText(filecheck.format_file_report(result, vt=self._current_vt()))
            return
        reports = [rep for rep in (result.get("files") or []) if isinstance(rep, dict)]
        set_rows(self.files_table, [self._file_row(rep, result) for rep in reports])
        self.files_card.setVisible(bool(reports))
        if not reports:
            self.report_view.setPlainText(filecheck.format_folder_report(result))
            return
        target = 0
        for i, rep in enumerate(reports):
            if rep.get("verdict") in ("threat", "suspicious", "error"):
                target = i
                break
        self.files_table.selectRow(target)
        item = self.files_table.item(target, 0)
        if item is not None:
            self.files_table.scrollToItem(item)
        self._file_selected()

    def _file_selected(self):
        if (self.last_result or {}).get("kind") != filecheck.KIND_FOLDER:
            return
        if self.files_table.rowCount() <= 0:
            return
        item = self.files_table.item(self.files_table.currentRow(), 0)
        rep = item.data(Qt.UserRole) if item is not None else None
        if isinstance(rep, dict):
            self.report_view.setPlaceholderText("")
            self.report_view.setPlainText(filecheck.format_file_report(rep))

    def _result_banner(self, result: dict, is_folder: bool):
        verdict = result.get("verdict") or "clean"
        cancelled = bool(result.get("cancelled"))
        if is_folder:
            checked = int(result.get("files_checked") or 0)
            total = int(result.get("files_total") or 0)
            threats = int(result.get("threats") or 0)
            suspicious = int(result.get("suspicious") or 0)
            errors = int(result.get("errors") or 0)
            if cancelled:
                self._warning_banner(
                    f"Проверка папки остановлена. Проверено файлов: {checked} из {total}. Найдено угроз: {threats}, "
                    f"подозрительных файлов: {suspicious}. Результаты неполные."
                )
                self.notify(
                    f"Проверка остановлена: проверено {checked} из {total}",
                    "bad" if threats else ("warn" if suspicious else "info"),
                )
            elif verdict == "error":
                self._warning_banner(
                    f"Не удалось проверить папку: {result.get('error') or 'ошибки доступа к файлам'}. Ошибок: {errors}."
                )
                self.notify("Не удалось проверить папку", "bad")
            elif threats or suspicious:
                self._warning_banner(
                    f"Проверка папки завершена: найдено угроз — {threats}, подозрительных файлов — {suspicious}, "
                    f"проверено файлов — {checked} из {total}. Файлы не изменялись и не удалялись — выберите файл в "
                    "таблице, чтобы изучить его подробный отчёт."
                )
                self.notify(
                    f"Проверка папки завершена: угроз {threats}, подозрительных файлов {suspicious}",
                    "bad" if threats else "warn",
                )
            else:
                self._info_banner(
                    f"Проверка папки завершена: проверено файлов — {checked} из {total}, угроз и подозрений не найдено. "
                    "Встроенная база не заменяет полноценный антивирус."
                )
                self.notify(f"Проверка папки завершена: файлов — {checked}, ничего не найдено", "ok")
            return

        name = str(result.get("name") or "файл")
        if cancelled:
            self._warning_banner(f"Проверка файла «{name}» остановлена — отчёт неполный.")
            self.notify("Проверка файла остановлена", "info")
        elif verdict == "error":
            self._warning_banner(f"Не удалось проверить файл «{name}»: {result.get('error') or 'неизвестная ошибка'}.")
            self.notify("Не удалось проверить файл", "bad")
        elif verdict == "threat":
            dets = result.get("detections") or []
            title = dets[0].get("name", "угроза") if dets else "угроза"
            self._warning_banner(
                f"Обнаружена угроза: {title}. Файл не изменялся, не удалялся и не запускался — не открывайте его без "
                "необходимости. Подробности с причинами и правилами — в отчёте ниже."
            )
            self.notify(f"Обнаружена угроза: {title}", "bad")
        elif verdict == "suspicious":
            count = len(result.get("detections") or [])
            self._warning_banner(
                f"Файл «{name}» выглядит подозрительно: сработало эвристик — {count}. Просмотрите причины и "
                "обнаружения в отчёте ниже."
            )
            self.notify(f"Файл подозрительный: сработало эвристик — {count}", "warn")
        else:
            extra = " Файл пуст." if int(result.get("size") or 0) == 0 else ""
            self._info_banner(
                f"Файл «{name}» чист: совпадений со встроенной базой {signatures.DB_VERSION} и эвристиками не "
                f"найдено.{extra} Встроенная база не заменяет полноценный антивирус."
            )
            self.notify("Файл чист: обнаружений не найдено", "ok")

    # ------------------------------------------------------------------
    # Report export
    # ------------------------------------------------------------------
    def _current_export(self) -> tuple[dict | None, dict | None]:
        """Return (report data, VirusTotal report) for what is currently shown."""
        result = self.last_result
        if not isinstance(result, dict) or not result:
            return None, None
        if result.get("kind") == filecheck.KIND_FOLDER:
            item = None
            if self.files_table.rowCount() > 0 and self.files_table.currentRow() >= 0:
                item = self.files_table.item(self.files_table.currentRow(), 0)
            rep = item.data(Qt.UserRole) if item is not None else None
            if isinstance(rep, dict):
                return rep, None
            return result, None
        vt = self.vt_report if self._current_file_report() is result else None
        return result, vt

    def _current_report_text(self) -> str:
        data, vt = self._current_export()
        if not isinstance(data, dict):
            return ""
        return filecheck.format_report(data, vt=vt)

    def _render_current_report(self):
        data, vt = self._current_export()
        if not isinstance(data, dict):
            return
        self.report_view.setPlaceholderText("")
        self.report_view.setPlainText(filecheck.format_report(data, vt=vt))

    def copy_report(self):
        text = self._current_report_text()
        if not text:
            self.notify("Отчёт ещё не сформирован", "warn")
            return
        clipboard = QApplication.clipboard()
        if clipboard is None:
            self.notify("Буфер обмена недоступен", "bad")
            return
        clipboard.setText(text)
        self.notify("Отчёт скопирован в буфер обмена", "ok")

    def save_report(self):
        data, vt = self._current_export()
        if not isinstance(data, dict):
            self.notify("Отчёт ещё не сформирован", "warn")
            return
        base_dir = os.path.expanduser("~")
        source = str(data.get("path") or "")
        stem = "отчёт"
        if source:
            src_dir = os.path.dirname(source)
            if src_dir and os.path.isdir(src_dir):
                base_dir = src_dir
            obj_name = os.path.splitext(os.path.basename(source))[0] or "объект"
            if data.get("kind") == filecheck.KIND_FOLDER:
                stem = f"отчёт_папки_{obj_name}"
            else:
                stem = f"отчёт_{obj_name}"
        default = os.path.join(base_dir, f"totalityX_{stem}.txt")
        path, selected = QFileDialog.getSaveFileName(
            self, "Сохранить отчёт", default, "Текстовый отчёт (*.txt);;JSON (*.json)",
        )
        if not path:
            return
        ext = os.path.splitext(path)[1].lower()
        if not ext:
            path += ".json" if "json" in str(selected or "").lower() else ".txt"
        try:
            if path.lower().endswith(".json"):
                content = filecheck.report_to_json(data, vt=vt)
            else:
                content = filecheck.format_report(data, vt=vt)
            with open(path, "w", encoding="utf-8", newline="\r\n") as fh:
                fh.write(content)
        except OSError as exc:
            self.notify(f"Не удалось сохранить отчёт: {exc}", "bad")
            return
        self.notify(f"Отчёт сохранён: {os.path.basename(path)}", "ok")

    def show_in_folder(self):
        result = self.last_result
        if not isinstance(result, dict) or not result:
            return
        path = str(result.get("path") or "")
        if not path:
            return
        try:
            if result.get("kind") == filecheck.KIND_FOLDER:
                winapi.open_folder(path)
            else:
                winapi.open_file_location(path)
        except Exception as exc:  # noqa: BLE001
            self.notify(f"Не удалось открыть папку: {exc}", "bad")

    # ------------------------------------------------------------------
    # VirusTotal
    # ------------------------------------------------------------------
    def _refresh_vt_ui(self):
        key = self._api_key()
        report = self._current_file_report()
        vt = self._current_vt()
        sha = str(((report or {}).get("hashes") or {}).get("sha256") or "")
        has_sha = bool(report is not None and virustotal.valid_sha256(sha))
        busy = bool(self._loading or self._task is not None)

        self.vt_btn.setVisible(bool(key))
        self.vt_btn.setEnabled(bool(key) and has_sha and not busy)
        self.vt_open_btn.setVisible(has_sha)
        self.vt_open_btn.setEnabled(has_sha)
        if not has_sha:
            self.vt_btn.setToolTip(
                "Сначала проверьте один файл: VirusTotal работает с одним файлом, для папки кнопка недоступна."
            )
        elif busy:
            self.vt_btn.setToolTip("Дождитесь завершения текущей операции.")
        else:
            self.vt_btn.setToolTip(
                "Найти файл в базе VirusTotal по SHA-256 (файл не передаётся в интернет). Если файла нет — будет "
                "предложено загрузить его с вашего подтверждения."
            )
        self._apply_vt_card(vt)

        parts: list[str] = []
        if self._vt_note:
            parts.append(self._vt_note)
        if not key:
            parts.append(
                "Ключ API не задан — добавьте его в разделе «Настройки», чтобы проверять файлы через VirusTotal "
                "(70+ антивирусов). Сейчас доступна только офлайн-проверка встроенным движком."
            )
        elif vt is not None:
            stats = vt.get("stats") or {}
            malicious = int(stats.get("malicious") or 0)
            suspicious = int(stats.get("suspicious") or 0)
            total = int(vt.get("engines_total") or 0)
            source = "файл загружен в VirusTotal" if vt.get("source") == "upload" else "поиск по SHA-256"
            parts.append(
                f"VirusTotal: {malicious + suspicious} из {total} обнаружений (источник: {source}). "
                "Подробности — в отчёте ниже."
            )
        elif has_sha:
            parts.append(
                "Нажмите «Проверить в VirusTotal»: сначала выполняется поиск по SHA-256 (файл не передаётся в "
                "интернет); загрузка содержимого — только после вашего подтверждения."
            )
        else:
            parts.append(
                "VirusTotal проверяет один файл. Выберите файл и нажмите «Проверить» — после этого станет доступна "
                "проверка по базе VirusTotal. Поиск по SHA-256 не передаёт файл в интернет."
            )
        self.vt_status_label.setText("\n".join(parts))

    def _apply_vt_card(self, vt: dict | None = None):
        if vt is None:
            vt = self._current_vt()
        if isinstance(vt, dict) and vt.get("found") is not False:
            stats = vt.get("stats") or {}
            malicious = int(stats.get("malicious") or 0)
            suspicious = int(stats.get("suspicious") or 0)
            total = int(vt.get("engines_total") or 0)
            bad = malicious + suspicious
            color = COLOR_BAD if malicious else (COLOR_WARN if suspicious else COLOR_OK)
            tone = "bad" if malicious else ("warn" if suspicious else "ok")
            pill = "угроза" if malicious else ("внимание" if suspicious else "чисто")
            source = "загрузка файла" if vt.get("source") == "upload" else "поиск по SHA-256"
            hint = (
                f"Вредоносных: {malicious} · подозрительных: {suspicious} · движков: {total} · источник: {source}"
            )
            self.c_vt.set_value(f"{bad} из {total}", hint, pill=(pill, tone))
            self.c_vt.value.setStyleSheet(f"color: {color};")
            return
        key = self._api_key()
        report = self._current_file_report()
        if not key:
            hint = "Ключ API не задан — добавьте в «Настройках»"
        elif report is None:
            hint = "Проверьте один файл, чтобы использовать VirusTotal" if self.last_result else "Необязательная проверка онлайн"
        else:
            hint = "Нажмите «Проверить в VirusTotal» (поиск по SHA-256)"
        self.c_vt.set_value("—", hint, pill=("", "muted"))
        self.c_vt.value.setStyleSheet("color: #ffffff;")

    def open_virustotal_page(self):
        report = self._current_file_report()
        sha = str(((report or {}).get("hashes") or {}).get("sha256") or "")
        if not virustotal.valid_sha256(sha):
            self.notify("Сначала проверьте один файл — SHA-256 ещё не рассчитан", "warn")
            return
        if winapi.open_url(virustotal.GUI_FILE_URL.format(sha256=sha)):
            self.notify("Страница файла открыта на virustotal.com", "info")
        else:
            self.notify("Не удалось открыть ссылку в браузере", "bad")

    def check_virustotal(self):
        if self._loading or self._task is not None:
            return
        key = self._api_key()
        if not key:
            self.notify("Ключ API VirusTotal не задан — добавьте его в «Настройках»", "warn")
            self._refresh_vt_ui()
            return
        report = self._current_file_report()
        if report is None:
            self.notify("VirusTotal проверяет один файл: выберите файл и нажмите «Проверить»", "warn")
            return
        sha = str((report.get("hashes") or {}).get("sha256") or "")
        if not virustotal.valid_sha256(sha):
            self.notify("SHA-256 файла не рассчитан — повторите проверку файла", "warn")
            return

        self._vt_note = ""
        self._pending_upload = False
        self._task = "vt"
        self._stopping = False
        self._cancel = threading.Event()
        cancel = self._cancel
        self.vt_report = None
        self._apply_vt_card(None)
        self._render_current_report()
        self.progress.setRange(0, 0)
        self.progress.show()
        self.status_label.setText("Поиск файла в базе VirusTotal по SHA-256…")
        self.status_label.show()
        self._info_banner("Запрос к VirusTotal: поиск по SHA-256 (файл не передаётся в интернет)…")
        self._set_running_ui(True)

        def work():
            try:
                found = virustotal.lookup_file(key, sha, cancel=cancel)
            except virustotal.VirusTotalError as exc:
                return {"error": exc.message, "kind": exc.kind}
            return {"vt": found, "not_found": found is None}

        self.run(work, on_done=self._vt_done, on_error=self._vt_error, on_finished=self._finish)
        self._refresh_vt_ui()

    def _vt_done(self, outcome: dict):
        if not isinstance(outcome, dict):
            return
        if "error" in outcome:
            self._vt_failed(str(outcome.get("error") or "неизвестная ошибка"), str(outcome.get("kind") or "error"))
            return
        vt = outcome.get("vt")
        if not vt:
            # Not in the VirusTotal database: upload only after explicit confirmation.
            self._pending_upload = True
            self._vt_note = (
                "Файл отсутствует в базе VirusTotal. Загрузка содержимого возможна только с вашего подтверждения."
            )
            self._info_banner("Файл отсутствует в базе VirusTotal — ожидается подтверждение загрузки…")
            self._refresh_vt_ui()
            QTimer.singleShot(0, self._confirm_and_upload)
            return
        self._apply_vt_result(vt)

    def _apply_vt_result(self, vt: dict):
        self.vt_report = vt
        stats = vt.get("stats") or {}
        malicious = int(stats.get("malicious") or 0)
        suspicious = int(stats.get("suspicious") or 0)
        total = int(vt.get("engines_total") or 0)
        bad = malicious + suspicious
        source = "файл загружен в VirusTotal" if vt.get("source") == "upload" else "поиск по SHA-256, файл не передавался"
        self._vt_note = ""
        self._render_current_report()
        if malicious:
            self._warning_banner(
                f"VirusTotal: файл обнаружен в {bad} из {total} антивирусов (вредоносных: {malicious}, "
                f"подозрительных: {suspicious}). Источник: {source}."
            )
            self.notify(f"VirusTotal: обнаружений {bad} из {total}", "bad")
        elif suspicious:
            self._warning_banner(
                f"VirusTotal: подозрительных срабатываний — {suspicious} из {total}. Источник: {source}."
            )
            self.notify(f"VirusTotal: подозрительных срабатываний — {suspicious}", "warn")
        else:
            self._info_banner(f"VirusTotal: обнаружений нет (0 из {total}). Источник: {source}.")
            self.notify(f"VirusTotal: обнаружений нет (0 из {total})", "ok")
        self._refresh_vt_ui()

    def _confirm_and_upload(self):
        if not self._pending_upload or self._loading or self._task is not None:
            return
        self._pending_upload = False
        key = self._api_key()
        report = self._current_file_report()
        if not key or report is None:
            self._refresh_vt_ui()
            return
        path = str(report.get("path") or "")
        name = str(report.get("name") or os.path.basename(path))
        size = int(report.get("size") or 0)
        limit_mb = virustotal.MAX_UPLOAD_BYTES // (1024 * 1024)
        if size > virustotal.MAX_UPLOAD_BYTES:
            self._vt_failed(
                f"Файл «{name}» отсутствует в базе VirusTotal, а его размер ({report.get('size_human') or size}) "
                f"превышает лимит публичного API ({limit_mb} МБ) — загрузка невозможна.",
                "too_large",
            )
            return
        sha = str((report.get("hashes") or {}).get("sha256") or "")
        ok = confirm(
            self, "Загрузка файла в VirusTotal",
            f"Файл «{name}» отсутствует в базе VirusTotal. Загрузить его для проверки?",
            "Загрузить в VirusTotal", danger=True,
            detail=(
                f"Содержимое файла ({report.get('size_human') or size}, SHA-256 {sha[:16]}…) будет передано "
                "стороннему сервису virustotal.com. Не загружайте файлы с личными, коммерческими или секретными "
                "данными. Если отказаться, файл никуда не отправляется."
            ),
        )
        if not ok:
            self._vt_note = "Файл отсутствует в базе VirusTotal. Загрузка отменена — содержимое файла не передавалось."
            self._info_banner("VirusTotal: загрузка отменена — файл не передавался.")
            self.notify("Загрузка в VirusTotal отменена", "info")
            self._refresh_vt_ui()
            return
        self._start_vt_upload(key, report)

    def _start_vt_upload(self, key: str, report: dict):
        path = str(report.get("path") or "")
        sha = str((report.get("hashes") or {}).get("sha256") or "")
        self._task = "vt"
        self._stopping = False
        self._cancel = threading.Event()
        cancel = self._cancel
        self.vt_report = None
        self._vt_note = ""
        self.progress.setRange(0, 0)
        self.progress.show()
        self.status_label.setText("Подготовка к загрузке файла в VirusTotal…")
        self.status_label.show()
        self._info_banner("Загрузка файла в VirusTotal…")
        self._set_running_ui(True)
        emit = self.progress_changed.emit

        def upload_progress(sent: int, total: int):
            emit({"phase": "vt", "stage": "upload", "sent": int(sent), "total": int(total)})

        def poll_progress(info: dict):
            payload = {"phase": "vt", "stage": "poll"}
            payload.update(info or {})
            emit(payload)

        def work():
            try:
                uploaded = virustotal.upload_file(key, path, progress=upload_progress, cancel=cancel)
                analysis_id = str(uploaded.get("analysis_id") or "")
                if not analysis_id and uploaded.get("file_id"):
                    found = virustotal.lookup_file(key, sha, cancel=cancel)
                    if found is None:
                        raise virustotal.VirusTotalError(
                            "Файл загружен, но отчёт VirusTotal ещё не готов. Повторите проверку позже.", "timeout",
                        )
                    found["source"] = "upload"
                    return {"vt": found}
                if not analysis_id:
                    raise virustotal.VirusTotalError(
                        "VirusTotal не вернул идентификатор проверки файла.", "bad_response",
                    )
                found = virustotal.wait_for_analysis(
                    key, analysis_id, sha, progress=poll_progress, cancel=cancel,
                )
                return {"vt": found}
            except virustotal.VirusTotalError as exc:
                return {"error": exc.message, "kind": exc.kind}

        self.run(work, on_done=self._vt_done, on_error=self._vt_error, on_finished=self._finish)
        self._refresh_vt_ui()

    def _vt_failed(self, message: str, kind: str = "error"):
        if kind == "cancelled":
            self._vt_note = "Запрос к VirusTotal отменён."
            self._info_banner("Запрос к VirusTotal отменён.")
            self.notify("Запрос к VirusTotal отменён", "info")
        else:
            self._vt_note = f"Ошибка VirusTotal: {message}"
            self._warning_banner(f"VirusTotal: {message}")
            self.notify(f"VirusTotal: {message}", "bad")
        self._refresh_vt_ui()

    def _vt_error(self, message: str):
        self._vt_failed(f"непредвиденная ошибка: {message}", "error")

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def shutdown(self, timeout_ms: int = 5000):
        """Cancel a running check / VirusTotal request and wait for worker threads before closing."""
        self._stopping = True
        self._pending_upload = False
        if self._cancel is not None:
            self._cancel.set()
        super().shutdown(timeout_ms)

    def on_show(self):
        # Never start a check automatically: the user chooses the target explicitly.
        self._loaded = True
        self._refresh_vt_ui()

