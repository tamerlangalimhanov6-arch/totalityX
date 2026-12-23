"""Offscreen UI tests for the deep file check page (FileCheckPage) and its Scanner entry point.

Run:
    .venv\\Scripts\\python.exe -X utf8 -m unittest tests.test_filecheck_ui -v
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
_SESSION_DATA = tempfile.mkdtemp(prefix="totalityx_filecheck_ui_tests_")
os.environ["TOTALITYX_DATA_DIR"] = _SESSION_DATA

from PySide6.QtCore import QMimeData, QPoint, QPointF, Qt, QUrl  # noqa: E402
from PySide6.QtGui import QDragEnterEvent, QDropEvent  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402
from shiboken6 import delete as _qt_delete  # noqa: E402

from totalityx.core import config, filecheck, signatures, virustotal, winapi  # noqa: E402
from totalityx.ui.pages import filecheck_page as filecheck_page_module  # noqa: E402
from totalityx.ui.pages import scanner_page as scanner_page_module  # noqa: E402
from totalityx.ui.pages.filecheck_page import FileCheckPage, _PathEdit  # noqa: E402
from totalityx.ui.pages.scanner_page import ScannerPage  # noqa: E402

_APP = QApplication.instance() or QApplication([])

VT_KEY = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2"


def tearDownModule():
    import logging

    root = logging.getLogger("totalityx")
    for handler in list(root.handlers):
        handler.close()
        root.removeHandler(handler)
    shutil.rmtree(_SESSION_DATA, ignore_errors=True)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def _zip_bytes(entries: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _vt_report(sha: str, malicious: int = 0, suspicious: int = 0, undetected: int = 10,
               source: str = "lookup") -> dict:
    stats = {
        "harmless": 0, "malicious": malicious, "suspicious": suspicious, "undetected": undetected,
        "timeout": 0, "confirmed-timeout": 0, "failure": 0, "type-unsupported": 0,
    }
    total = sum(stats.values())
    detections = []
    for i in range(malicious):
        detections.append({
            "engine": f"EngineM{i}", "category": "malicious", "result": f"Trojan.Test{i}",
            "version": "1.0", "update": "20261222", "method": "blacklist",
        })
    for i in range(suspicious):
        detections.append({
            "engine": f"EngineS{i}", "category": "suspicious", "result": f"Suspicious.Test{i}",
            "version": "2.0", "update": "20261221", "method": "heuristic",
        })
    return {
        "found": True, "source": source, "sha256": sha, "stats": stats, "engines_total": total,
        "detections": detections, "names": ["sample.bin"], "meaningful_name": "sample.bin",
        "type_description": "Text", "size": 12, "times_submitted": 3, "reputation": 0,
        "votes": {"harmless": 1, "malicious": 0}, "tags": ["text"],
        "threat_label": "", "signature_info": {},
        "first_submission_date": "2026-12-20 10:00:00 UTC",
        "last_submission_date": "2026-12-21 10:00:00 UTC",
        "last_analysis_date": "2026-12-22 10:00:00 UTC",
        "last_modification_date": "2026-12-22 10:00:00 UTC",
        "gui_url": f"https://www.virustotal.com/gui/file/{sha}",
    }


class FakeMain:
    def __init__(self, cfg: dict):
        self.config = cfg
        self.toasts: list[tuple[str, str]] = []
        self.navigated: list[str] = []

    def notify(self, text: str, tone: str = "ok"):
        self.toasts.append((text, tone))

    def navigate(self, name: str):
        self.navigated.append(name)


class FileCheckUiTestBase(unittest.TestCase):
    @staticmethod
    def _track_page(page):
        """Stop background work and destroy the top-level widget deterministically after the test."""
        def dispose():
            try:
                page.shutdown(1500)
            finally:
                try:
                    _qt_delete(page)
                except RuntimeError:
                    pass
                QApplication.processEvents()
        return dispose

    def setUp(self):
        self._old_env = os.environ.get("TOTALITYX_DATA_DIR")
        self.data_dir = tempfile.mkdtemp(prefix="totalityx_fc_ui_data_")
        self.work = Path(tempfile.mkdtemp(prefix="totalityx_fc_ui_work_"))
        os.environ["TOTALITYX_DATA_DIR"] = self.data_dir
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        if self._old_env is None:
            os.environ.pop("TOTALITYX_DATA_DIR", None)
        else:
            os.environ["TOTALITYX_DATA_DIR"] = self._old_env
        shutil.rmtree(self.work, ignore_errors=True)
        shutil.rmtree(self.data_dir, ignore_errors=True)

    def _write(self, rel: str, data) -> Path:
        path = self.work / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, str):
            data = data.encode("utf-8")
        path.write_bytes(data)
        return path

    def _hash_rule(self, data: bytes, rule_id: str, name: str, severity: str = "high") -> dict:
        digest = hashlib.sha256(data).hexdigest()
        rule = {
            "id": rule_id, "name": name, "severity": severity, "category": "Сигнатура",
            "description": "Совпадение с тестовой хэш-сигнатурой (безвредные данные).",
        }
        patcher = mock.patch.dict(signatures.HASH_SIGNATURES, {digest: rule})
        patcher.start()
        self.addCleanup(patcher.stop)
        return rule


class _NoNavMain:
    def __init__(self, cfg: dict):
        self.config = cfg
        self.toasts: list[tuple[str, str]] = []

    def notify(self, text: str, tone: str = "ok"):
        self.toasts.append((text, tone))


# ---------------------------------------------------------------------------
# Shared helpers for page tests
# ---------------------------------------------------------------------------

class FileCheckPageTestBase(FileCheckUiTestBase):
    def _make_page(self, cfg: dict | None = None) -> tuple[FakeMain, FileCheckPage]:
        base = dict(config.DEFAULTS)
        if cfg:
            base.update(cfg)
        main = FakeMain(base)
        page = FileCheckPage(main)
        self.addCleanup(self._track_page(page))
        return main, page

    def _wait_until(self, predicate, timeout: float = 8.0, message: str = "Операция не завершилась вовремя"):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            QApplication.processEvents()
            if predicate():
                return
            time.sleep(0.01)
        QApplication.processEvents()
        if not predicate():
            self.fail(message)

    def _wait_idle(self, page: FileCheckPage, timeout: float = 10.0):
        self._wait_until(
            lambda: not page._loading and page._task is None
            and not any(w.isRunning() for w in list(getattr(page, "_tx_workers", []))),
            timeout=timeout, message="Проверка не завершилась за отведённое время",
        )
        QApplication.processEvents()

    def _run_check(self, page: FileCheckPage, path) -> None:
        page.set_path(str(path))
        page.start_check()
        self._wait_idle(page)

    def _checked_file_page(self, name: str = "sample.txt", data: bytes = b"hello virustotal",
                           cfg: dict | None = None) -> tuple[FakeMain, FileCheckPage, Path]:
        path = self._write(name, data)
        main, page = self._make_page(cfg if cfg is not None else {"virustotal_api_key": VT_KEY})
        self._run_check(page, path)
        return main, page, path


# ---------------------------------------------------------------------------
# FileCheckPage: initial state, target selection, validation
# ---------------------------------------------------------------------------

class FileCheckPageBasicsTests(FileCheckPageTestBase):
    def test_initial_state_without_and_with_key(self):
        main, page = self._make_page()
        self.assertIn("Глубокая проверка одного файла или папки", page.banner.text())
        self.assertEqual(page.banner.objectName(), "infoBanner")
        self.assertEqual(page.report_view.placeholderText(), filecheck_page_module._REPORT_PLACEHOLDER)
        self.assertTrue(page.check_btn.isEnabled())
        self.assertFalse(page.stop_btn.isEnabled())
        self.assertEqual(page.stop_btn.text(), "Остановить")
        self.assertTrue(page.progress.isHidden())
        self.assertTrue(page.status_label.isHidden())
        self.assertTrue(page.files_card.isHidden())
        self.assertTrue(page.zip_chk.isChecked())
        for btn in (page.copy_btn, page.save_btn, page.show_btn, page.vt_btn):
            self.assertFalse(btn.isEnabled())
        self.assertEqual(page.c_verdict.value.text(), "—")
        self.assertEqual(page.c_verdict.hint.text(), "Проверка ещё не запускалась")
        self.assertEqual(page.c_detections.value.text(), "—")
        self.assertEqual(page.c_files.value.text(), "—")
        self.assertEqual(page.c_zip.value.text(), "—")
        self.assertEqual(page.c_vt.value.text(), "—")
        self.assertEqual(page.c_vt.hint.text(), "Ключ API не задан — добавьте в «Настройках»")
        self.assertTrue(page.vt_btn.isHidden())
        self.assertTrue(page.vt_open_btn.isHidden())
        self.assertIn("Ключ API не задан", page.vt_status_label.text())
        self.assertIn(signatures.DB_VERSION, page.db_label.text())
        self.assertIn("только чтение", page.db_label.text())

        _main_bad, page_bad = self._make_page({"virustotal_api_key": "short"})
        self.assertTrue(page_bad.vt_btn.isHidden())  # an invalid key is treated as empty

        _main_cfg, page_unchecked = self._make_page({"scan_zip": False})
        self.assertFalse(page_unchecked.zip_chk.isChecked())

        main_key, page_key = self._make_page({"virustotal_api_key": VT_KEY})
        self.assertFalse(page_key.vt_btn.isHidden())
        self.assertFalse(page_key.vt_btn.isEnabled())
        self.assertTrue(page_key.vt_open_btn.isHidden())
        self.assertEqual(
            page_key.vt_btn.toolTip(),
            "Сначала проверьте один файл: VirusTotal работает с одним файлом, для папки кнопка недоступна.",
        )
        self.assertIn("VirusTotal проверяет один файл", page_key.vt_status_label.text())
        self.assertEqual(page_key.c_vt.hint.text(), "Необязательная проверка онлайн")

    def test_zip_checkbox_persists_and_handles_save_error(self):
        main, page = self._make_page()
        page.zip_chk.setChecked(False)
        self.assertFalse(main.config["scan_zip"])
        self.assertFalse(config.load_config()["scan_zip"])
        page.zip_chk.setChecked(True)
        self.assertTrue(main.config["scan_zip"])
        self.assertTrue(config.load_config()["scan_zip"])
        with mock.patch.object(filecheck_page_module.config_mod, "save_config", side_effect=OSError("read only")):
            page.zip_chk.setChecked(False)
        self.assertFalse(main.config["scan_zip"])  # settings save failure must not break checking
        self.assertFalse(page._loading)

    def test_pick_file_and_folder_dialogs_and_start_dir(self):
        _main, page = self._make_page()
        file_path = self._write("picked.txt", b"x")
        folder = self.work / "picked_dir"
        folder.mkdir()
        home = os.path.expanduser("~")
        with mock.patch.object(filecheck_page_module.QFileDialog, "getOpenFileName",
                               return_value=(str(file_path), "")) as dlg:
            page.pick_file_btn.click()
        self.assertEqual(page.path_edit.text(), os.path.normpath(str(file_path)))
        args = dlg.call_args.args
        self.assertIs(args[0], page)
        self.assertEqual(args[1], "Выбрать файл для проверки")
        self.assertEqual(os.path.normcase(args[2]), os.path.normcase(home if os.path.isdir(home) else os.getcwd()))
        self.assertIn("Все файлы (*.*)", args[3])

        with mock.patch.object(filecheck_page_module.QFileDialog, "getExistingDirectory",
                               return_value=str(folder)) as dlg2:
            page.pick_folder_btn.click()
        self.assertEqual(page.path_edit.text(), os.path.normpath(str(folder)))
        args2 = dlg2.call_args.args
        self.assertIs(args2[0], page)
        self.assertEqual(args2[1], "Выбрать папку для проверки")
        self.assertEqual(os.path.normcase(args2[2]), os.path.normcase(str(self.work)))

        # Cancelled dialogs leave the path untouched.
        before = page.path_edit.text()
        with mock.patch.object(filecheck_page_module.QFileDialog, "getOpenFileName", return_value=("", "")):
            page.pick_file_btn.click()
        with mock.patch.object(filecheck_page_module.QFileDialog, "getExistingDirectory", return_value=""):
            page.pick_folder_btn.click()
        self.assertEqual(page.path_edit.text(), before)

        # set_path strips quotes/whitespace and ignores empty input.
        page.set_path(f'  "{file_path}"  ')
        self.assertEqual(page.path_edit.text(), os.path.normpath(str(file_path)))
        page.set_path("")
        page.set_path("   ")
        self.assertEqual(page.path_edit.text(), os.path.normpath(str(file_path)))

    def test_path_drop_accepts_local_files_only(self):
        _main, page = self._make_page()
        edit = page.path_edit
        target = self._write("dropped.txt", b"x")

        class _Ev:
            def __init__(self, mime):
                self._mime = mime

            def mimeData(self):  # noqa: N802
                return self._mime

        mime = QMimeData()
        mime.setUrls([QUrl("https://example.com/file.txt"), QUrl.fromLocalFile(str(target))])
        enter = QDragEnterEvent(QPoint(4, 4), Qt.CopyAction, mime, Qt.LeftButton, Qt.NoModifier)
        edit.dragEnterEvent(enter)
        self.assertTrue(enter.isAccepted())
        move = QDragEnterEvent(QPoint(4, 4), Qt.CopyAction, mime, Qt.LeftButton, Qt.NoModifier)
        edit.dragMoveEvent(move)
        self.assertTrue(move.isAccepted())
        drop = QDropEvent(QPointF(4.0, 4.0), Qt.CopyAction, mime, Qt.LeftButton, Qt.NoModifier)
        edit.dropEvent(drop)
        self.assertTrue(drop.isAccepted())
        self.assertEqual(edit.text(), os.path.normpath(str(target)))

        # Remote-only URLs are rejected and never become a path.
        remote = QMimeData()
        remote.setUrls([QUrl("https://example.com/page")])
        before = edit.text()
        enter2 = QDragEnterEvent(QPoint(4, 4), Qt.CopyAction, remote, Qt.LeftButton, Qt.NoModifier)
        edit.dragEnterEvent(enter2)
        self.assertFalse(enter2.isAccepted())
        move2 = QDragEnterEvent(QPoint(4, 4), Qt.CopyAction, remote, Qt.LeftButton, Qt.NoModifier)
        edit.dragMoveEvent(move2)
        self.assertFalse(move2.isAccepted())
        drop2 = QDropEvent(QPointF(4.0, 4.0), Qt.CopyAction, remote, Qt.LeftButton, Qt.NoModifier)
        edit.dropEvent(drop2)
        self.assertFalse(drop2.isAccepted())
        self.assertEqual(edit.text(), before)

        self.assertEqual(_PathEdit._first_local(_Ev(None)), "")
        self.assertEqual(_PathEdit._first_local(_Ev(QMimeData())), "")
        self.assertEqual(_PathEdit._first_local(_Ev(remote)), "")
        both = QMimeData()
        both.setUrls([QUrl("ftp://host/x"), QUrl.fromLocalFile(str(target))])
        first = _PathEdit._first_local(_Ev(both))
        self.assertEqual(os.path.normcase(os.path.normpath(first)), os.path.normcase(str(target)))

    def test_start_check_validation_and_guards(self):
        main, page = self._make_page()
        page.start_check()
        self.assertEqual(page.banner.objectName(), "warningBanner")
        self.assertIn("Укажите путь к файлу или папке", page.banner.text())
        self.assertEqual(main.toasts[-1], ("Укажите путь к файлу или папке", "warn"))
        self.assertFalse(page._loading)
        self.assertIsNone(page._task)

        page.path_edit.setText('   "  "  ')
        page.start_check()
        self.assertEqual(main.toasts[-1], ("Укажите путь к файлу или папке", "warn"))
        self.assertFalse(page._loading)

        missing = self.work / "no_such_file_xyz.txt"
        page.set_path(str(missing))
        page.start_check()
        expected_path = os.path.abspath(str(missing))
        self.assertEqual(page.banner.text(), f"Файл или папка не найдены: {expected_path}")
        self.assertEqual(page.banner.objectName(), "warningBanner")
        self.assertEqual(main.toasts[-1], ("Указанный путь не найден", "bad"))
        self.assertFalse(page._loading)
        self.assertIsNone(page._task)

        # While a task is active, start_check() does nothing.
        path = self._write("ok.txt", b"hello")
        page.set_path(str(path))
        page._loading = True
        page._task = "check"
        before = len(main.toasts)
        page.start_check()
        self.assertEqual(len(main.toasts), before)
        self.assertFalse(page.has_run)
        page._loading = False
        page._task = None

        # Quotes/whitespace are trimmed and the field is normalized to the absolute path.
        page.path_edit.setText(f'  "{path}"  ')
        page.start_check()
        self._wait_idle(page)
        self.assertTrue(page.has_run)
        self.assertEqual(page.last_result["verdict"], "clean")
        self.assertEqual(page.path_edit.text(), os.path.abspath(str(path)))
        self.assertEqual(main.toasts[-1], ("Файл чист: обнаружений не найдено", "ok"))


# ---------------------------------------------------------------------------
# FileCheckPage: real check flows and cards
# ---------------------------------------------------------------------------

class FileCheckPageResultTests(FileCheckPageTestBase):
    def test_real_clean_and_empty_file_flows(self):
        data = b"Hello, clean world!\nSecond line.\n"
        path = self._write("notes.txt", data)
        main, page = self._make_page()
        page.set_path(str(path))
        page.start_check()
        # Running state right after start (worker results arrive only via the event loop).
        self.assertTrue(page._loading)
        self.assertEqual(page._task, "check")
        self.assertFalse(page.check_btn.isEnabled())
        self.assertTrue(page.stop_btn.isEnabled())
        self.assertFalse(page.pick_file_btn.isEnabled())
        self.assertFalse(page.pick_folder_btn.isEnabled())
        self.assertFalse(page.path_edit.isEnabled())
        self.assertFalse(page.zip_chk.isEnabled())
        self.assertFalse(page.progress.isHidden())
        self.assertFalse(page.status_label.isHidden())
        self.assertEqual(page.status_label.text(), "Подготовка к проверке…")
        self.assertEqual(page.banner.text(), "Выполняется проверка…")
        self.assertEqual(page.report_view.placeholderText(),
                         "Идёт проверка… Подробный отчёт появится после её завершения.")
        self.assertEqual(page.c_verdict.value.text(), "…")
        self.assertEqual(page.c_verdict.hint.text(), "Идёт проверка…")
        self._wait_idle(page)

        report = page.last_result
        self.assertEqual(report["verdict"], "clean")
        self.assertTrue(page.has_run)
        self.assertEqual(page.banner.objectName(), "infoBanner")
        self.assertIn("Файл «notes.txt» чист", page.banner.text())
        self.assertIn(f"встроенной базой {signatures.DB_VERSION}", page.banner.text())
        self.assertIn("Встроенная база не заменяет полноценный антивирус.", page.banner.text())
        self.assertEqual(main.toasts[-1], ("Файл чист: обнаружений не найдено", "ok"))
        self.assertEqual(page.c_verdict.value.text(), "Чисто")
        self.assertEqual(page.c_verdict.pill.text(), "чисто")
        self.assertEqual(page.c_verdict.pill.property("tone"), "ok")
        self.assertEqual(page.c_verdict.hint.text(),
                         f"Встроенная база {signatures.DB_VERSION} и эвристики: совпадений нет")
        self.assertEqual(page.c_verdict.value.styleSheet(), f"color: {filecheck_page_module.COLOR_OK};")
        self.assertEqual(page.c_detections.value.text(), "0")
        self.assertEqual(page.c_detections.pill.text(), "нет")
        self.assertEqual(page.c_detections.pill.property("tone"), "ok")
        self.assertEqual(page.c_detections.hint.text(), "Срабатывания движка, эвристик и записей ZIP")
        self.assertEqual(page.c_files.value.text(), "1")
        self.assertEqual(page.c_files.hint.text(), f"{len(data)} байт · Текстовый файл")
        self.assertEqual(page.c_files.pill.text(), "только чтение")
        self.assertEqual(page.c_files.pill.property("tone"), "muted")
        self.assertEqual(page.c_zip.value.text(), "—")
        self.assertEqual(page.c_zip.hint.text(), "Файл не является ZIP-архивом")
        self.assertTrue(page.check_btn.isEnabled())
        self.assertFalse(page.stop_btn.isEnabled())
        self.assertEqual(page.stop_btn.text(), "Остановить")
        self.assertTrue(page.path_edit.isEnabled())
        self.assertTrue(page.zip_chk.isEnabled())
        self.assertTrue(page.progress.isHidden())
        self.assertTrue(page.status_label.isHidden())
        self.assertTrue(page.files_card.isHidden())
        self.assertEqual(page.files_table.rowCount(), 0)
        for btn in (page.copy_btn, page.save_btn, page.show_btn):
            self.assertTrue(btn.isEnabled())
        text = page.report_view.toPlainText()
        self.assertIn("Вердикт: ЧИСТО", text)
        self.assertIn(f"SHA-256: {report['hashes']['sha256']}", text)
        self.assertNotIn("VirusTotal (virustotal.com)", text)
        self.assertEqual(page.progress.value(), 100)

        empty = self._write("empty.txt", b"")
        main2, page2 = self._make_page()
        self._run_check(page2, empty)
        self.assertEqual(page2.last_result["verdict"], "clean")
        self.assertEqual(page2.banner.objectName(), "infoBanner")
        self.assertIn("Файл «empty.txt» чист", page2.banner.text())
        self.assertIn("Файл пуст.", page2.banner.text())
        self.assertEqual(page2.c_files.hint.text(), "0 байт · Пустой файл")
        text = page2.report_view.toPlainText()
        self.assertIn("Файл пуст.", text)
        self.assertIn("Проанализировано: 0 из 0 байт (полностью)", text)

    def test_real_suspicious_and_threat_flows(self):
        susp = self._write("report.pdf.exe", b"plain harmless content")
        main, page = self._make_page()
        self._run_check(page, susp)
        self.assertEqual(page.last_result["verdict"], "suspicious")
        self.assertEqual(page.banner.objectName(), "warningBanner")
        self.assertEqual(
            page.banner.text(),
            "Файл «report.pdf.exe» выглядит подозрительно: сработало эвристик — 1. Просмотрите причины и "
            "обнаружения в отчёте ниже.",
        )
        self.assertEqual(main.toasts[-1], ("Файл подозрительный: сработало эвристик — 1", "warn"))
        self.assertEqual(page.c_verdict.value.text(), "Подозрительно")
        self.assertEqual(page.c_verdict.pill.text(), "внимание")
        self.assertEqual(page.c_verdict.pill.property("tone"), "warn")
        self.assertEqual(page.c_verdict.hint.text(), "Обнаружения: Двойное расширение")
        self.assertEqual(page.c_verdict.value.styleSheet(), f"color: {filecheck_page_module.COLOR_WARN};")
        self.assertEqual(page.c_detections.value.text(), "1")
        self.assertEqual(page.c_detections.pill.text(), "внимание")
        self.assertEqual(page.c_detections.pill.property("tone"), "warn")
        self.assertEqual(page.c_detections.value.styleSheet(), f"color: {filecheck_page_module.COLOR_WARN};")
        text = page.report_view.toPlainText()
        self.assertIn("Вердикт: ПОДОЗРИТЕЛЬНО", text)
        self.assertIn("Двойное расширение", text)

        data = b"harmless bytes flagged by a custom test signature"
        bad = self._write("bad.bin", data)
        self._hash_rule(data, "ui_hash", "UI-угроза")
        main2, page2 = self._make_page()
        self._run_check(page2, bad)
        type_label = page2.last_result["type"]["label"]
        self.assertEqual(page2.last_result["verdict"], "threat")
        self.assertEqual(page2.banner.objectName(), "warningBanner")
        self.assertEqual(
            page2.banner.text(),
            "Обнаружена угроза: UI-угроза. Файл не изменялся, не удалялся и не запускался — не открывайте его без "
            "необходимости. Подробности с причинами и правилами — в отчёте ниже.",
        )
        self.assertEqual(main2.toasts[-1], ("Обнаружена угроза: UI-угроза", "bad"))
        self.assertEqual(page2.c_verdict.value.text(), "Угроза")
        self.assertEqual(page2.c_verdict.pill.text(), "угроза")
        self.assertEqual(page2.c_verdict.pill.property("tone"), "bad")
        self.assertEqual(page2.c_verdict.hint.text(), "Обнаружения: UI-угроза")
        self.assertEqual(page2.c_verdict.value.styleSheet(), f"color: {filecheck_page_module.COLOR_BAD};")
        self.assertEqual(page2.c_detections.value.text(), "1")
        self.assertEqual(page2.c_detections.pill.text(), "угроза")
        self.assertEqual(page2.c_detections.pill.property("tone"), "bad")
        self.assertEqual(page2.c_detections.hint.text(), "Срабатывания движка, эвристик и записей ZIP")
        self.assertEqual(page2.c_files.hint.text(), f"{len(data)} байт · {type_label}")
        text = page2.report_view.toPlainText()
        self.assertIn("Вердикт: УГРОЗА", text)
        self.assertIn("UI-угроза", text)
        self.assertIn("ui_hash", text)

    def test_real_zip_flows_and_zip_card(self):
        good_zip = self._write("good.zip", _zip_bytes({"a.txt": b"hello", "b.txt": b"world"}))
        _main, page = self._make_page()
        self._run_check(page, good_zip)
        self.assertEqual(page.last_result["verdict"], "clean")
        self.assertEqual(page.c_zip.value.text(), "2")
        self.assertEqual(page.c_zip.hint.text(), "Файлов в архиве: 2 · проанализировано: 2 · пропущено: 0")
        self.assertEqual(page.c_zip.pill.text(), "чисто")
        self.assertEqual(page.c_zip.pill.property("tone"), "ok")
        self.assertEqual(page.c_zip.value.styleSheet(), f"color: {filecheck_page_module.COLOR_OK};")
        self.assertIn("Содержимое ZIP-архива", page.report_view.toPlainText())

        susp_zip = self._write("susp.zip", _zip_bytes({"readme.txt": b"ok", "invoice.pdf.exe": b"plain"}))
        _main2, page2 = self._make_page()
        self._run_check(page2, susp_zip)
        self.assertEqual(page2.last_result["verdict"], "suspicious")
        self.assertEqual(page2.c_verdict.value.text(), "Подозрительно")
        self.assertEqual(page2.c_detections.value.text(), "1")
        self.assertIn("и записей ZIP: 1", page2.c_detections.hint.text())
        self.assertEqual(page2.c_zip.value.text(), "2")
        self.assertEqual(
            page2.c_zip.hint.text(),
            "Файлов в архиве: 2 · проанализировано: 2 · пропущено: 0 · угроз: 0, подозрений: 1",
        )
        self.assertEqual(page2.c_zip.pill.text(), "внимание")
        self.assertEqual(page2.c_zip.pill.property("tone"), "warn")
        self.assertIn("Вердикт: ПОДОЗРИТЕЛЬНО", page2.report_view.toPlainText())
        self.assertIn("[Подозрительно] invoice.pdf.exe", page2.report_view.toPlainText())

        threat_payload = b"zip payload flagged by test signature"
        self._hash_rule(threat_payload, "zip_ui_hash", "ZIP-угроза")
        bad_zip = self._write("bad.zip", _zip_bytes({"inner/payload.bin": threat_payload, "ok.txt": b"clean"}))
        _main3, page3 = self._make_page()
        self._run_check(page3, bad_zip)
        self.assertEqual(page3.last_result["verdict"], "threat")
        self.assertEqual(page3.c_verdict.hint.text(), "Обнаружения: ZIP-угроза")
        self.assertEqual(page3.c_detections.value.text(), "1")
        self.assertEqual(page3.c_zip.value.text(), "2")
        self.assertEqual(
            page3.c_zip.hint.text(),
            "Файлов в архиве: 2 · проанализировано: 2 · пропущено: 0 · угроз: 1, подозрений: 0",
        )
        self.assertEqual(page3.c_zip.pill.text(), "угроза")
        self.assertEqual(page3.c_zip.pill.property("tone"), "bad")
        self.assertEqual(page3.c_detections.pill.property("tone"), "bad")
        self.assertEqual(page3.c_zip.value.styleSheet(), f"color: {filecheck_page_module.COLOR_BAD};")
        self.assertIn("ZIP-угроза", page3.report_view.toPlainText())

        # ZIP checkbox off: archive content is not inspected and the setting is saved.
        main4, page4 = self._make_page()
        page4.zip_chk.setChecked(False)
        self.assertFalse(main4.config["scan_zip"])
        self._run_check(page4, bad_zip)
        self.assertIsNone(page4.last_result["zip"])
        self.assertEqual(page4.last_result["verdict"], "clean")
        self.assertEqual(page4.c_zip.value.text(), "—")
        self.assertEqual(page4.c_zip.hint.text(), "Проверка ZIP-архивов отключена")
        self.assertEqual(page4.c_zip.pill.text(), "")
        self.assertNotIn("Содержимое ZIP-архива", page4.report_view.toPlainText())

        # Corrupt archive: the report still works and the card explains the problem.
        broken = self._write("broken.zip", b"PK\x03\x04garbage")
        _main5, page5 = self._make_page()
        self._run_check(page5, broken)
        self.assertEqual(page5.last_result["verdict"], "clean")
        self.assertEqual(page5.c_zip.value.text(), "—")
        self.assertTrue(page5.c_zip.hint.text().startswith("Архив не открыт: "))
        self.assertEqual(page5.c_zip.pill.text(), "ошибка")
        self.assertEqual(page5.c_zip.pill.property("tone"), "warn")
        self.assertEqual(page5.c_zip.value.styleSheet(), f"color: {filecheck_page_module.COLOR_WARN};")
        self.assertIn("Архив не удалось открыть", page5.report_view.toPlainText())

    def test_real_folder_flow_table_selection_and_cards(self):
        threat_data = b"folder ui threat payload"
        self._hash_rule(threat_data, "folder_ui_hash", "Папка UI-угроза")
        root = self.work / "folder"
        self._write("folder/a_clean.txt", b"clean text")
        self._write("folder/b_report.pdf.exe", b"plain")
        self._write("folder/c_bad.bin", threat_data)
        self._write("folder/sub/d_clean.txt", b"nested clean")
        main, page = self._make_page({"virustotal_api_key": VT_KEY})
        self._run_check(page, root)
        result = page.last_result
        self.assertEqual(result["kind"], "folder")
        self.assertEqual(result["verdict"], "threat")
        # Table: one row per checked file, relative names, detection names.
        self.assertFalse(page.files_card.isHidden())
        self.assertEqual(page.files_table.rowCount(), 4)
        self.assertEqual([page.files_table.item(r, 1).text() for r in range(4)],
                         ["a_clean.txt", "b_report.pdf.exe", "c_bad.bin", "sub\\d_clean.txt"])
        self.assertEqual([page.files_table.item(r, 0).text() for r in range(4)],
                         ["Чисто", "Подозрительно", "Угроза", "Чисто"])
        self.assertEqual(page.files_table.item(0, 4).text(), "—")
        self.assertEqual(page.files_table.item(1, 4).text(), "Двойное расширение")
        self.assertEqual(page.files_table.item(2, 4).text(), "Папка UI-угроза")
        self.assertEqual(page.files_table.item(2, 4).toolTip(), "Папка UI-угроза")
        self.assertEqual(os.path.normcase(page.files_table.item(3, 1).toolTip()),
                         os.path.normcase(str((root / "sub" / "d_clean.txt").resolve())))
        self.assertEqual(page.files_table.item(0, 2).text(), "Текстовый файл")
        self.assertEqual(page.files_table.item(0, 3).text(), "10 байт")
        self.assertEqual(page.files_table.item(2, 3).text(), f"{len(threat_data)} байт")
        data = page.files_table.item(2, 0).data(Qt.UserRole)
        self.assertEqual(data["name"], "c_bad.bin")
        # Auto-selected the first flagged row (suspicious, not the clean first row).
        self.assertEqual(page.files_table.currentRow(), 1)
        text = page.report_view.toPlainText()
        self.assertIn("Вердикт: ПОДОЗРИТЕЛЬНО", text)
        self.assertIn("b_report.pdf.exe", text)
        # Selecting rows switches the shown file report.
        page.files_table.selectRow(2)
        text = page.report_view.toPlainText()
        self.assertIn("Вердикт: УГРОЗА", text)
        self.assertIn("c_bad.bin", text)
        page.files_table.selectRow(0)
        text = page.report_view.toPlainText()
        self.assertIn("Вердикт: ЧИСТО", text)
        self.assertIn("a_clean.txt", text)
        # Header cards.
        self.assertEqual(page.c_verdict.value.text(), "Угроза")
        self.assertEqual(page.c_verdict.pill.text(), "угроза")
        self.assertEqual(page.c_verdict.pill.property("tone"), "bad")
        self.assertEqual(page.c_verdict.hint.text(), "Угроз: 1 · подозрительных файлов: 1 · ошибок: 0")
        self.assertEqual(page.c_detections.value.text(), "2")
        self.assertEqual(page.c_detections.hint.text(), "Угроз: 1 · подозрительных файлов: 1 · срабатываний: 2")
        self.assertEqual(page.c_detections.pill.text(), "угроза")
        self.assertEqual(page.c_files.value.text(), "4")
        self.assertEqual(page.c_files.hint.text(), "из 4 найденных · ошибок: 0")
        self.assertEqual(page.c_files.pill.text(), "")
        self.assertEqual(page.c_zip.value.text(), "—")
        self.assertEqual(page.c_zip.hint.text(), "В проверенных файлах ZIP-архивов нет")
        self.assertEqual(page.c_vt.value.text(), "—")
        self.assertEqual(page.c_vt.hint.text(), "Проверьте один файл, чтобы использовать VirusTotal")
        # Banner and toast.
        self.assertEqual(page.banner.objectName(), "warningBanner")
        self.assertEqual(
            page.banner.text(),
            "Проверка папки завершена: найдено угроз — 1, подозрительных файлов — 1, проверено файлов — 4 из 4. "
            "Файлы не изменялись и не удалялись — выберите файл в таблице, чтобы изучить его подробный отчёт.",
        )
        self.assertEqual(main.toasts[-1], ("Проверка папки завершена: угроз 1, подозрительных файлов 1", "bad"))
        # VirusTotal works with one file only.
        self.assertFalse(page.vt_btn.isHidden())
        self.assertFalse(page.vt_btn.isEnabled())
        self.assertEqual(
            page.vt_btn.toolTip(),
            "Сначала проверьте один файл: VirusTotal работает с одним файлом, для папки кнопка недоступна.",
        )
        self.assertTrue(page.vt_open_btn.isHidden())
        self.assertIn("VirusTotal проверяет один файл", page.vt_status_label.text())
        page.check_virustotal()
        self.assertEqual(main.toasts[-1], ("VirusTotal проверяет один файл: выберите файл и нажмите «Проверить»", "warn"))
        page.open_virustotal_page()
        self.assertEqual(main.toasts[-1], ("Сначала проверьте один файл — SHA-256 ещё не рассчитан", "warn"))

    def test_real_folder_cards_for_zips_missing_and_disabled(self):
        root = self.work / "zips"
        self._write("zips/arch.zip", _zip_bytes({"a.txt": b"hello", "b.txt": b"world"}))
        self._write("zips/note.txt", b"just notes")
        _main, page = self._make_page()
        self._run_check(page, root)
        self.assertEqual(page.c_zip.value.text(), "2")
        self.assertEqual(page.c_zip.hint.text(), "ZIP-архивов: 1 · проанализировано записей (без распаковки)")
        self.assertEqual(page.c_zip.pill.text(), "проверены")
        self.assertEqual(page.c_zip.pill.property("tone"), "info")
        self.assertTrue(page.progress.isHidden())

        page.zip_chk.setChecked(False)
        self._run_check(page, root)
        self.assertEqual(page.c_zip.value.text(), "—")
        self.assertEqual(page.c_zip.hint.text(), "Проверка ZIP-архивов была отключена")
        self.assertEqual(page.c_zip.pill.text(), "")

        plain = self.work / "plain"
        self._write("plain/note.txt", b"just notes")
        _main2, page2 = self._make_page()
        self._run_check(page2, plain)
        self.assertEqual(page2.c_zip.value.text(), "—")
        self.assertEqual(page2.c_zip.hint.text(), "В проверенных файлах ZIP-архивов нет")


# ---------------------------------------------------------------------------
# FileCheckPage: errors, cancellation, progress
# ---------------------------------------------------------------------------

class FileCheckPageStateTests(FileCheckPageTestBase):
    def test_folder_error_clean_suspicious_empty_and_cancelled_flows(self):
        # Only an unreadable file -> error verdict, not "clean".
        root_bad = self.work / "one_bad"
        bad = self._write("one_bad/secret.txt", b"secret")
        real_open = open
        bad_norm = os.path.normcase(str(bad.resolve()))

        def fake_open(file, *args, **kwargs):
            if os.path.normcase(os.path.abspath(str(file))) == bad_norm:
                raise PermissionError("доступ запрещён")
            return real_open(file, *args, **kwargs)

        main, page = self._make_page()
        page.set_path(str(root_bad))
        with mock.patch("builtins.open", side_effect=fake_open):
            page.start_check()
            self._wait_idle(page)
        result = page.last_result
        self.assertEqual(result["verdict"], "error")
        self.assertFalse(page.files_card.isHidden())
        self.assertEqual(page.files_table.rowCount(), 1)
        self.assertEqual(page.files_table.item(0, 0).text(), "Не удалось проверить")
        self.assertEqual(page.files_table.item(0, 4).text(), "Не удалось прочитать файл: доступ запрещён")
        self.assertEqual(page.files_table.currentRow(), 0)
        self.assertEqual(page.c_verdict.value.text(), "Ошибка")
        self.assertEqual(page.c_verdict.pill.text(), "ошибка")
        self.assertEqual(page.c_verdict.pill.property("tone"), "bad")
        self.assertEqual(page.c_verdict.hint.text(), "Угроз: 0 · подозрительных файлов: 0 · ошибок: 1")
        self.assertEqual(page.c_files.value.text(), "1")
        self.assertEqual(page.c_files.hint.text(), "из 1 найденных · ошибок: 1")
        self.assertEqual(page.banner.objectName(), "warningBanner")
        self.assertEqual(page.banner.text(), "Не удалось проверить папку: ошибки доступа к файлам. Ошибок: 1.")
        self.assertEqual(main.toasts[-1], ("Не удалось проверить папку", "bad"))
        self.assertIn("Вердикт: НЕ УДАЛОСЬ ПРОВЕРИТЬ", page.report_view.toPlainText())
        self.assertTrue(page.copy_btn.isEnabled())
        self.assertTrue(page.save_btn.isEnabled())

        # Clean folder.
        clean_root = self.work / "clean_dir"
        self._write("clean_dir/a.txt", b"hello")
        self._write("clean_dir/b.txt", b"world")
        main2, page2 = self._make_page()
        self._run_check(page2, clean_root)
        self.assertEqual(page2.last_result["verdict"], "clean")
        self.assertFalse(page2.files_card.isHidden())
        self.assertEqual(page2.files_table.rowCount(), 2)
        self.assertEqual(page2.files_table.currentRow(), 0)
        self.assertEqual(page2.c_verdict.value.text(), "Чисто")
        self.assertEqual(page2.c_verdict.pill.text(), "чисто")
        self.assertEqual(page2.c_verdict.pill.property("tone"), "ok")
        self.assertEqual(page2.c_detections.pill.text(), "нет")
        self.assertEqual(page2.c_detections.pill.property("tone"), "ok")
        self.assertEqual(page2.banner.objectName(), "infoBanner")
        self.assertEqual(
            page2.banner.text(),
            "Проверка папки завершена: проверено файлов — 2 из 2, угроз и подозрений не найдено. "
            "Встроенная база не заменяет полноценный антивирус.",
        )
        self.assertEqual(main2.toasts[-1], ("Проверка папки завершена: файлов — 2, ничего не найдено", "ok"))

        # Suspicious-only folder.
        susp_root = self.work / "susp_dir"
        self._write("susp_dir/report.pdf.exe", b"plain")
        main_s, page_s = self._make_page()
        self._run_check(page_s, susp_root)
        self.assertEqual(page_s.last_result["verdict"], "suspicious")
        self.assertEqual(page_s.banner.objectName(), "warningBanner")
        self.assertEqual(
            page_s.banner.text(),
            "Проверка папки завершена: найдено угроз — 0, подозрительных файлов — 1, проверено файлов — 1 из 1. "
            "Файлы не изменялись и не удалялись — выберите файл в таблице, чтобы изучить его подробный отчёт.",
        )
        self.assertEqual(main_s.toasts[-1], ("Проверка папки завершена: угроз 0, подозрительных файлов 1", "warn"))
        self.assertEqual(page_s.c_verdict.value.text(), "Подозрительно")
        self.assertEqual(page_s.c_verdict.pill.property("tone"), "warn")
        self.assertEqual(page_s.c_detections.value.text(), "1")
        self.assertEqual(page_s.c_detections.pill.text(), "внимание")
        self.assertEqual(page_s.c_detections.pill.property("tone"), "warn")
        self.assertEqual(page_s.c_detections.value.styleSheet(), f"color: {filecheck_page_module.COLOR_WARN};")

        # Empty folder.
        empty_root = self.work / "empty_dir"
        empty_root.mkdir()
        main_e, page_e = self._make_page()
        self._run_check(page_e, empty_root)
        self.assertEqual(page_e.last_result["verdict"], "clean")
        self.assertTrue(page_e.files_card.isHidden())
        self.assertEqual(page_e.files_table.rowCount(), 0)
        text = page_e.report_view.toPlainText()
        self.assertTrue(text.startswith("=== Отчёт о проверке папки ==="))
        self.assertIn("--- Все проверенные файлы (0) ---", text)
        self.assertEqual(page_e.c_files.value.text(), "0")
        self.assertEqual(page_e.c_files.hint.text(), "из 0 найденных · ошибок: 0")
        self.assertEqual(main_e.toasts[-1], ("Проверка папки завершена: файлов — 0, ничего не найдено", "ok"))
        self.assertEqual(page_e.banner.objectName(), "infoBanner")
        with mock.patch.object(filecheck_page_module.QFileDialog, "getSaveFileName",
                               return_value=("", "")) as dlg:
            page_e.save_report()
        self.assertEqual(os.path.basename(dlg.call_args.args[2]), "totalityX_отчёт_папки_empty_dir.txt")

        # Folder result carrying an explicit error message.
        main_f, page_f = self._make_page()
        err_result = filecheck.check_folder(str(empty_root))
        err_result.update({"verdict": "error", "verdict_ru": "Не удалось проверить",
                           "error": "нет доступа к папке", "errors": 2})
        page_f._done(err_result)
        self.assertEqual(page_f.banner.objectName(), "warningBanner")
        self.assertEqual(page_f.banner.text(), "Не удалось проверить папку: нет доступа к папке. Ошибок: 2.")
        self.assertEqual(main_f.toasts[-1], ("Не удалось проверить папку", "bad"))
        self.assertEqual(page_f.c_verdict.hint.text(), "Угроз: 0 · подозрительных файлов: 0 · ошибок: 2")
        self.assertEqual(page_f.c_files.hint.text(), "из 0 найденных · ошибок: 2")
        self.assertIn("Вердикт: НЕ УДАЛОСЬ ПРОВЕРИТЬ — нет доступа к папке", page_f.report_view.toPlainText())

        # Cancelled folder result (the worker stops before checking anything).
        cancel_root = self.work / "cancel_dir"
        self._write("cancel_dir/a.txt", b"hello")
        main_c, page_c = self._make_page()

        def fake_cancelled_check(path_arg, zip_enabled=True, progress=None, cancel=None, **kw):
            ev = threading.Event()
            ev.set()
            return filecheck.check_folder(path_arg, zip_enabled=zip_enabled, cancel=ev)

        with mock.patch.object(filecheck_page_module.filecheck, "check_path", side_effect=fake_cancelled_check):
            page_c.set_path(str(cancel_root))
            page_c.start_check()
            self._wait_idle(page_c)
        self.assertTrue(page_c.last_result["cancelled"])
        self.assertEqual(page_c.last_result["verdict"], "cancelled")
        self.assertTrue(page_c.files_card.isHidden())
        self.assertEqual(page_c.c_verdict.value.text(), "Остановлено")
        self.assertEqual(page_c.c_verdict.pill.text(), "остановлено")
        self.assertEqual(page_c.c_verdict.pill.property("tone"), "warn")
        self.assertEqual(page_c.c_verdict.hint.text(), "Угроз: 0 · подозрительных файлов: 0 · ошибок: 0")
        self.assertEqual(page_c.c_files.value.text(), "0")
        self.assertEqual(page_c.c_files.hint.text(), "из 0 найденных · ошибок: 0 · остановлено")
        self.assertEqual(page_c.banner.objectName(), "warningBanner")
        self.assertEqual(
            page_c.banner.text(),
            "Проверка папки остановлена. Проверено файлов: 0 из 0. Найдено угроз: 0, подозрительных файлов: 0. "
            "Результаты неполные.",
        )
        self.assertEqual(main_c.toasts[-1], ("Проверка остановлена: проверено 0 из 0", "info"))
        self.assertIn("Вердикт: ПРОВЕРКА ОСТАНОВЛЕНА — результаты неполные", page_c.report_view.toPlainText())
        self.assertTrue(page_c.copy_btn.isEnabled())
        self.assertTrue(page_c.check_btn.isEnabled())
        self.assertFalse(page_c.stop_btn.isEnabled())
        self.assertTrue(page_c.progress.isHidden())
        self.assertTrue(page_c.status_label.isHidden())

    def test_single_file_cancelled_report_flow(self):
        path = self._write("cfile.txt", b"hello")
        main, page = self._make_page()

        def fake_cancelled_check(path_arg, zip_enabled=True, progress=None, cancel=None, **kw):
            ev = threading.Event()
            ev.set()
            return filecheck._check_file(path_arg, cancel=ev, zip_enabled=zip_enabled)

        with mock.patch.object(filecheck_page_module.filecheck, "check_path", side_effect=fake_cancelled_check):
            self._run_check(page, path)
        self.assertTrue(page.last_result["cancelled"])
        self.assertEqual(page.c_verdict.value.text(), "Остановлено")
        self.assertEqual(page.c_verdict.pill.text(), "остановлено")
        self.assertEqual(page.c_verdict.pill.property("tone"), "warn")
        self.assertEqual(page.c_verdict.hint.text(), "Проверка остановлена — отчёт неполный")
        self.assertEqual(page.c_detections.value.text(), "0")
        self.assertEqual(page.c_detections.pill.text(), "нет")
        self.assertEqual(page.c_files.value.text(), "0")
        self.assertEqual(page.c_files.hint.text(), "Файл не прочитан")
        self.assertEqual(page.c_files.pill.text(), "только чтение")
        self.assertEqual(page.c_zip.value.text(), "—")
        self.assertEqual(page.c_zip.hint.text(), "Файл не является ZIP-архивом")
        self.assertEqual(page.banner.objectName(), "warningBanner")
        self.assertEqual(page.banner.text(), "Проверка файла «cfile.txt» остановлена — отчёт неполный.")
        self.assertEqual(main.toasts[-1], ("Проверка файла остановлена", "info"))
        self.assertIn("Вердикт: ПРОВЕРКА ОСТАНОВЛЕНА — результаты неполные", page.report_view.toPlainText())
        self.assertTrue(page.copy_btn.isEnabled())
        self.assertTrue(page.check_btn.isEnabled())
        self.assertFalse(page.stop_btn.isEnabled())
        self.assertTrue(page.progress.isHidden())
        self.assertTrue(page.status_label.isHidden())

    def test_worker_exception_shows_error_and_disables_export(self):
        path = self._write("boom.txt", b"hello")
        main, page = self._make_page()
        with mock.patch.object(filecheck_page_module.filecheck, "check_path", side_effect=RuntimeError("boom")):
            self._run_check(page, path)
        self.assertFalse(page.has_run)
        self.assertEqual(page.last_result, {})
        self.assertEqual(page.banner.objectName(), "warningBanner")
        self.assertEqual(page.banner.text(), "Ошибка проверки: boom")
        self.assertEqual(main.toasts[-1], ("Ошибка проверки: boom", "bad"))
        self.assertEqual(page.c_verdict.value.text(), "—")
        self.assertEqual(page.c_verdict.hint.text(), "Проверка не выполнена")
        self.assertEqual(page.c_verdict.pill.text(), "ошибка")
        self.assertEqual(page.c_verdict.pill.property("tone"), "bad")
        self.assertEqual(page.c_files.value.text(), "—")
        self.assertEqual(page.c_files.hint.text(), "Проверка не выполнена")
        for btn in (page.copy_btn, page.save_btn, page.show_btn, page.vt_btn):
            self.assertFalse(btn.isEnabled())
        self.assertTrue(page.check_btn.isEnabled())
        self.assertFalse(page.stop_btn.isEnabled())
        self.assertTrue(page.progress.isHidden())
        self.assertTrue(page.status_label.isHidden())
        self.assertEqual(page.report_view.placeholderText(), filecheck_page_module._REPORT_PLACEHOLDER)
        self.assertEqual(page.report_view.toPlainText(), "")
        self.assertFalse(page._loading)
        self.assertIsNone(page._task)

    def test_stop_during_check_and_shutdown(self):
        path = self._write("slow.txt", b"hello")
        main, page = self._make_page()
        started = threading.Event()

        def slow_check(path_arg, zip_enabled=True, progress=None, cancel=None, **kw):
            started.set()
            if progress is not None:
                progress({"phase": "file", "current": path_arg, "name": os.path.basename(path_arg),
                          "stage": "Чтение и хэширование…", "bytes_done": 2, "bytes_total": 5,
                          "file_percent": 40.0})
            while not cancel.is_set():
                time.sleep(0.005)
            ev = threading.Event()
            ev.set()
            return filecheck._check_file(path_arg, cancel=ev)

        with mock.patch.object(filecheck_page_module.filecheck, "check_path", side_effect=slow_check):
            page.set_path(str(path))
            page.start_check()
            self._wait_until(lambda: started.is_set() and page._task == "check")
            self._wait_until(lambda: "Чтение и хэширование…" in page.status_label.text())
            self.assertEqual(page.banner.text(), "Проверка файла… 40% · Чтение и хэширование…")
            self.assertFalse(page.check_btn.isEnabled())
            self.assertTrue(page.stop_btn.isEnabled())
            page._stop()
            self.assertTrue(page._stopping)
            self.assertTrue(page._cancel.is_set())
            self.assertFalse(page.stop_btn.isEnabled())
            self.assertEqual(page.stop_btn.text(), "Остановка…")
            self.assertEqual(page.banner.objectName(), "warningBanner")
            self.assertEqual(page.banner.text(), "Остановка проверки…")
            self._wait_idle(page)
        self.assertTrue(page.last_result["cancelled"])
        self.assertEqual(page.banner.text(), "Проверка файла «slow.txt» остановлена — отчёт неполный.")
        self.assertEqual(main.toasts[-1], ("Проверка файла остановлена", "info"))
        self.assertFalse(page._stopping)
        self.assertIsNone(page._cancel)
        self.assertIsNone(page._task)
        self.assertTrue(page.check_btn.isEnabled())
        self.assertFalse(page.stop_btn.isEnabled())
        self.assertEqual(page.stop_btn.text(), "Остановить")
        # _stop() on an idle page does nothing.
        banner_before = page.banner.text()
        page._stop()
        self.assertEqual(page.banner.text(), banner_before)
        self.assertFalse(page._stopping)

        # shutdown() cancels a running worker and waits for it.
        _main2, page2 = self._make_page()
        started2 = threading.Event()

        def slow_check2(path_arg, zip_enabled=True, progress=None, cancel=None, **kw):
            started2.set()
            while not cancel.is_set():
                time.sleep(0.005)
            ev = threading.Event()
            ev.set()
            return filecheck._check_file(path_arg, cancel=ev)

        with mock.patch.object(filecheck_page_module.filecheck, "check_path", side_effect=slow_check2):
            page2.set_path(str(path))
            page2.start_check()
            self._wait_until(lambda: started2.is_set())
            cancel_event = page2._cancel
            page2._pending_upload = True
            page2.shutdown(3000)
            self.assertTrue(cancel_event.is_set())
            self.assertFalse(page2._pending_upload)
            workers = list(getattr(page2, "_tx_workers", []))
            self.assertFalse(any(w.isRunning() for w in workers))
        self._wait_idle(page2)
        self.assertEqual(page2.last_result["verdict"], "cancelled")
        self.assertIn("остановлена", page2.banner.text())
        self.assertTrue(page2.check_btn.isEnabled())
        self.assertIsNone(page2._task)
        # shutdown() on an idle page is harmless.
        page2.shutdown(100)

    def test_progress_handlers_file_folder_and_ignored(self):
        _main, page = self._make_page()
        page.progress.show()
        page._task = "check"
        page._on_progress({"phase": "file", "current": r"C:\Temp\big.bin", "name": "big.bin",
                           "stage": "Чтение и хэширование…", "bytes_done": 1024, "bytes_total": 2048,
                           "file_percent": 50.0})
        self.assertEqual(page.progress.value(), 50)
        self.assertEqual(page.banner.text(), "Проверка файла… 50% · Чтение и хэширование…")
        self.assertEqual(page.status_label.text(),
                         "Чтение и хэширование… · big.bin · прочитано 1,0 КБ из 2,0 КБ")
        self.assertEqual(page.c_verdict.value.text(), "…")
        self.assertEqual(page.c_verdict.hint.text(), "Чтение и хэширование…")
        self.assertEqual(page.c_files.value.text(), "1")
        self.assertEqual(page.c_files.hint.text(), "Прочитано: 50%")

        page._on_progress({"phase": "file", "current": r"C:\Temp\empty.bin", "name": "empty.bin",
                           "stage": "Анализ", "bytes_done": 0, "bytes_total": 0, "file_percent": 62.6})
        self.assertEqual(page.progress.value(), 62)
        self.assertEqual(page.banner.text(), "Проверка файла… 63% · Анализ")
        self.assertEqual(page.status_label.text(), "Анализ · empty.bin")
        self.assertEqual(page.c_files.hint.text(), "Прочитано: 63%")

        folder = str(self.work)
        page._on_progress({"phase": "folder", "current": folder, "name": "folder",
                           "stage": "Подготовка списка файлов…", "files_total": 10, "files_checked": 0,
                           "percent": 0.0})
        self.assertEqual(page.progress.value(), 0)
        self.assertEqual(page.banner.text(), "Подготовка списка файлов…")
        self.assertEqual(page.status_label.text(), f"Папка: {folder}")

        long_path = "C:\\" + ("очень_длинная_папка\\" * 9) + "file.bin"
        self.assertGreater(len(long_path), 120)
        page._on_progress({"phase": "folder", "current": long_path, "name": "file.bin",
                           "stage": "Анализ сигнатур…", "files_total": 10, "files_checked": 3,
                           "percent": 34.4, "file_percent": 90.0})
        self.assertEqual(page.progress.value(), 34)
        self.assertEqual(page.banner.text(), "Проверка папки… 34% · файлов проверено: 3 из 10 · текущий: file.bin")
        self.assertEqual(page.status_label.text(),
                         f"Анализ сигнатур… · файл 4 из 10 · {filecheck_page_module._short_path(long_path)}")
        self.assertEqual(page.c_files.value.text(), "3")
        self.assertEqual(page.c_files.hint.text(), "из 10 · идёт проверка…")
        self.assertEqual(page.c_verdict.value.text(), "…")
        self.assertEqual(page.c_verdict.hint.text(), "Проверка папки: 3 из 10")

        # The final folder event has phase "done" and must stay in folder mode.
        page._on_progress({"phase": "done", "current": folder, "name": "folder", "stage": "Готово",
                           "files_done": 4, "files_total": 4, "files_checked": 4, "percent": 100.0})
        self.assertEqual(page.progress.value(), 100)
        self.assertEqual(page.banner.text(), "Проверка папки завершена: обработано файлов 4 из 4…")
        self.assertEqual(page.c_files.value.text(), "4")
        self.assertEqual(page.c_files.hint.text(), "из 4 · идёт проверка…")

        # Ignored snapshots.
        before = (page.banner.text(), page.status_label.text(), page.progress.value())
        page._on_progress("not a dict")
        page._on_progress(None)
        page._stopping = True
        page._on_progress({"phase": "file", "name": "a", "stage": "Y", "file_percent": 5.0,
                           "bytes_done": 0, "bytes_total": 0})
        page._stopping = False
        page._task = "vt"
        page._on_progress({"phase": "file", "name": "a", "stage": "Z", "file_percent": 9.0})
        self.assertEqual((page.banner.text(), page.status_label.text(), page.progress.value()), before)
        page._task = None
        page._on_progress({"phase": "file", "name": "a", "stage": "W", "file_percent": 99.0})
        self.assertEqual((page.banner.text(), page.status_label.text(), page.progress.value()), before)

        # VirusTotal progress snapshots update the indeterminate progress and banner.
        page._task = "vt"
        page._on_progress({"phase": "vt", "stage": "upload", "sent": 64, "total": 128})
        self.assertEqual(page.progress.value(), 50)
        self.assertEqual((page.progress.minimum(), page.progress.maximum()), (0, 100))
        self.assertEqual(page.banner.text(), "Загрузка файла в VirusTotal… 50% (64 Б из 128 Б)")
        self.assertEqual(page.status_label.text(), "Отправка содержимого файла в VirusTotal…")
        page._on_progress({"phase": "vt", "stage": "upload", "sent": 0, "total": 0})
        self.assertEqual(page.progress.value(), 0)
        self.assertEqual(page.banner.text(), "Загрузка файла в VirusTotal… 0% (0 Б из 0 Б)")
        page._on_progress({"phase": "vt", "stage": "poll", "elapsed": 30.0, "polls": 2})
        self.assertEqual((page.progress.minimum(), page.progress.maximum()), (0, 0))
        self.assertEqual(page.banner.text(), "VirusTotal анализирует файл… прошло 30 с · опрос 2")
        self.assertEqual(page.status_label.text(),
                         "Ожидание завершения анализа в VirusTotal… (обычно 15–60 секунд)")
        page._stopping = True
        page._on_progress({"phase": "vt", "stage": "poll", "elapsed": 99.0, "polls": 9})
        self.assertEqual(page.banner.text(), "VirusTotal анализирует файл… прошло 30 с · опрос 2")
        page._stopping = False
        page._task = None


# ---------------------------------------------------------------------------
# FileCheckPage: VirusTotal lookup, confirmation and upload
# ---------------------------------------------------------------------------

class FileCheckPageVtTests(FileCheckPageTestBase):
    def test_vt_visibility_tooltips_and_open_page(self):
        path = self._write("doc.txt", b"hello vt")
        main, page = self._make_page()
        self.assertTrue(page.vt_btn.isHidden())
        self.assertTrue(page.vt_open_btn.isHidden())
        page.check_virustotal()
        self.assertEqual(main.toasts[-1], ("Ключ API VirusTotal не задан — добавьте его в «Настройках»", "warn"))
        self.assertIsNone(page._task)
        page.open_virustotal_page()
        self.assertEqual(main.toasts[-1], ("Сначала проверьте один файл — SHA-256 ещё не рассчитан", "warn"))
        self.assertEqual(page._vt_note, "")

        main2, page2 = self._make_page({"virustotal_api_key": VT_KEY})
        page2.check_virustotal()
        self.assertEqual(main2.toasts[-1], ("VirusTotal проверяет один файл: выберите файл и нажмите «Проверить»", "warn"))
        self.assertIsNone(page2._task)

        self._run_check(page2, path)
        sha = page2.last_result["hashes"]["sha256"]
        self.assertTrue(page2.vt_btn.isEnabled())
        self.assertFalse(page2.vt_open_btn.isHidden())
        self.assertTrue(page2.vt_open_btn.isEnabled())
        self.assertTrue(page2.vt_btn.toolTip().startswith("Найти файл в базе VirusTotal по SHA-256"))
        self.assertIn("Нажмите «Проверить в VirusTotal»", page2.vt_status_label.text())
        self.assertEqual(page2.c_vt.hint.text(), "Нажмите «Проверить в VirusTotal» (поиск по SHA-256)")

        with mock.patch.object(winapi, "open_url", return_value=True) as open_mock:
            page2.open_virustotal_page()
        open_mock.assert_called_once_with(f"https://www.virustotal.com/gui/file/{sha}")
        self.assertEqual(main2.toasts[-1], ("Страница файла открыта на virustotal.com", "info"))
        with mock.patch.object(winapi, "open_url", return_value=False):
            page2.open_virustotal_page()
        self.assertEqual(main2.toasts[-1], ("Не удалось открыть ссылку в браузере", "bad"))

        original_text = page2.path_edit.text()
        page2.path_edit.setText(str(self._write("other.txt", b"other")))
        self.assertFalse(page2.vt_btn.isEnabled())
        self.assertTrue(page2.vt_open_btn.isHidden())
        self.assertIn("VirusTotal проверяет один файл", page2.vt_status_label.text())
        self.assertEqual(page2.c_vt.hint.text(), "Проверьте один файл, чтобы использовать VirusTotal")

        page2.path_edit.setText(original_text)
        self.assertTrue(page2.vt_btn.isEnabled())
        self.assertTrue(page2.vt_open_btn.isEnabled())
        self.assertIn("Нажмите «Проверить в VirusTotal»", page2.vt_status_label.text())

        bad = dict(page2.last_result)
        bad["hashes"] = dict(bad["hashes"], sha256="not-a-sha")
        page2.last_result = bad
        page2._refresh_vt_ui()
        self.assertFalse(page2.vt_btn.isEnabled())
        self.assertTrue(page2.vt_open_btn.isHidden())
        page2.check_virustotal()
        self.assertEqual(main2.toasts[-1], ("SHA-256 файла не рассчитан — повторите проверку файла", "warn"))
        with mock.patch.object(winapi, "open_url") as open_mock2:
            page2.open_virustotal_page()
        open_mock2.assert_not_called()
        self.assertEqual(main2.toasts[-1], ("Сначала проверьте один файл — SHA-256 ещё не рассчитан", "warn"))

    def test_vt_lookup_success_variants_and_report_export(self):
        main, page, _path = self._checked_file_page("sample.txt", b"hello virustotal")
        sha = page.last_result["hashes"]["sha256"]
        vt = _vt_report(sha, malicious=1, suspicious=1, undetected=8)
        with mock.patch.object(virustotal, "lookup_file", return_value=vt) as lookup_mock:
            page.check_virustotal()
            self.assertEqual(page._task, "vt")
            self.assertTrue(page._loading)
            self.assertFalse(page.check_btn.isEnabled())
            self.assertTrue(page.stop_btn.isEnabled())
            self.assertFalse(page.vt_btn.isEnabled())
            self.assertEqual((page.progress.minimum(), page.progress.maximum()), (0, 0))
            self.assertFalse(page.progress.isHidden())
            self.assertEqual(page.status_label.text(), "Поиск файла в базе VirusTotal по SHA-256…")
            self.assertEqual(page.banner.text(),
                             "Запрос к VirusTotal: поиск по SHA-256 (файл не передаётся в интернет)…")
            self._wait_idle(page)
        self.assertEqual(lookup_mock.call_count, 1)
        args, kwargs = lookup_mock.call_args
        self.assertEqual(args, (VT_KEY, sha))
        self.assertIsInstance(kwargs["cancel"], threading.Event)
        self.assertIs(page.vt_report, vt)
        self.assertEqual(page._vt_note, "")
        self.assertEqual(page.banner.objectName(), "warningBanner")
        self.assertEqual(
            page.banner.text(),
            "VirusTotal: файл обнаружен в 2 из 10 антивирусов (вредоносных: 1, подозрительных: 1). "
            "Источник: поиск по SHA-256, файл не передавался.",
        )
        self.assertEqual(main.toasts[-1], ("VirusTotal: обнаружений 2 из 10", "bad"))
        self.assertEqual(page.c_vt.value.text(), "2 из 10")
        self.assertEqual(page.c_vt.hint.text(),
                         "Вредоносных: 1 · подозрительных: 1 · движков: 10 · источник: поиск по SHA-256")
        self.assertEqual(page.c_vt.pill.text(), "угроза")
        self.assertEqual(page.c_vt.pill.property("tone"), "bad")
        self.assertEqual(page.c_vt.value.styleSheet(), f"color: {filecheck_page_module.COLOR_BAD};")
        self.assertIn("VirusTotal: 2 из 10 обнаружений (источник: поиск по SHA-256). Подробности — в отчёте ниже.",
                      page.vt_status_label.text())
        text = page.report_view.toPlainText()
        self.assertIn("--- VirusTotal (virustotal.com) ---", text)
        self.assertIn("Источник: поиск по SHA-256 (файл не передавался в VirusTotal)", text)
        self.assertIn("[Вредоносное] EngineM0 1.0, базы 20261222: Trojan.Test0", text)
        self.assertIn("Обнаружений: 2 из 10 (вредоносных: 1, подозрительных: 1)", text)
        self.assertTrue(page.vt_btn.isEnabled())
        self.assertTrue(page.vt_open_btn.isEnabled())
        self.assertTrue(page.check_btn.isEnabled())
        self.assertFalse(page.stop_btn.isEnabled())
        self.assertTrue(page.progress.isHidden())
        self.assertIsNone(page._task)

        # Copy and save include the VirusTotal section for the current file.
        page.copy_report()
        self.assertEqual(main.toasts[-1], ("Отчёт скопирован в буфер обмена", "ok"))
        self.assertIn("--- VirusTotal (virustotal.com) ---", QApplication.clipboard().text())
        json_path = self.work / "export_vt.json"
        with mock.patch.object(filecheck_page_module.QFileDialog, "getSaveFileName",
                               return_value=(str(json_path), "JSON (*.json)")):
            page.save_report()
        self.assertEqual(main.toasts[-1], ("Отчёт сохранён: export_vt.json", "ok"))
        parsed = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(parsed["kind"], "file")
        self.assertEqual(parsed["virustotal"]["stats"]["malicious"], 1)
        self.assertEqual(parsed["virustotal"]["source"], "lookup")
        txt_path = self.work / "with_vt.txt"
        with mock.patch.object(filecheck_page_module.QFileDialog, "getSaveFileName",
                               return_value=(str(txt_path), "Текстовый отчёт (*.txt)")):
            page.save_report()
        self.assertIn("--- VirusTotal (virustotal.com) ---", txt_path.read_text(encoding="utf-8"))

        # Suspicious-only VirusTotal verdict.
        main2, page2, _ = self._checked_file_page("sample2.txt", b"hello virustotal 2")
        sha2 = page2.last_result["hashes"]["sha256"]
        vt2 = _vt_report(sha2, malicious=0, suspicious=2, undetected=8)
        with mock.patch.object(virustotal, "lookup_file", return_value=vt2):
            page2.check_virustotal()
            self._wait_idle(page2)
        self.assertEqual(page2.banner.objectName(), "warningBanner")
        self.assertEqual(
            page2.banner.text(),
            "VirusTotal: подозрительных срабатываний — 2 из 10. Источник: поиск по SHA-256, файл не передавался.",
        )
        self.assertEqual(main2.toasts[-1], ("VirusTotal: подозрительных срабатываний — 2", "warn"))
        self.assertEqual(page2.c_vt.value.text(), "2 из 10")
        self.assertEqual(page2.c_vt.pill.text(), "внимание")
        self.assertEqual(page2.c_vt.pill.property("tone"), "warn")
        self.assertEqual(page2.c_vt.value.styleSheet(), f"color: {filecheck_page_module.COLOR_WARN};")

        # Clean VirusTotal report.
        main3, page3, _ = self._checked_file_page("sample3.txt", b"hello virustotal 3")
        sha3 = page3.last_result["hashes"]["sha256"]
        vt3 = _vt_report(sha3, malicious=0, suspicious=0, undetected=12)
        with mock.patch.object(virustotal, "lookup_file", return_value=vt3):
            page3.check_virustotal()
            self._wait_idle(page3)
        self.assertEqual(page3.banner.objectName(), "infoBanner")
        self.assertEqual(
            page3.banner.text(),
            "VirusTotal: обнаружений нет (0 из 12). Источник: поиск по SHA-256, файл не передавался.",
        )
        self.assertEqual(main3.toasts[-1], ("VirusTotal: обнаружений нет (0 из 12)", "ok"))
        self.assertEqual(page3.c_vt.value.text(), "0 из 12")
        self.assertEqual(page3.c_vt.pill.text(), "чисто")
        self.assertEqual(page3.c_vt.pill.property("tone"), "ok")
        self.assertEqual(page3.c_vt.value.styleSheet(), f"color: {filecheck_page_module.COLOR_OK};")
        self.assertEqual(page3.c_vt.hint.text(),
                         "Вредоносных: 0 · подозрительных: 0 · движков: 12 · источник: поиск по SHA-256")
        self.assertIn("Отчёт на сайте: https://www.virustotal.com/gui/file/" + sha3, page3.report_view.toPlainText())

    def test_vt_lookup_error_cancel_unexpected_and_recovery(self):
        main, page, _path = self._checked_file_page("sample.txt", b"hello virustotal")
        sha = page.last_result["hashes"]["sha256"]
        base_report = page.report_view.toPlainText()
        with mock.patch.object(virustotal, "lookup_file",
                               side_effect=virustotal.VirusTotalError("Лимит запросов исчерпан", "rate_limit")):
            page.check_virustotal()
            self._wait_idle(page)
        self.assertEqual(page._vt_note, "Ошибка VirusTotal: Лимит запросов исчерпан")
        self.assertEqual(page.banner.objectName(), "warningBanner")
        self.assertEqual(page.banner.text(), "VirusTotal: Лимит запросов исчерпан")
        self.assertEqual(main.toasts[-1], ("VirusTotal: Лимит запросов исчерпан", "bad"))
        self.assertTrue(page.vt_status_label.text().startswith("Ошибка VirusTotal: Лимит запросов исчерпан\n"))
        self.assertIn("Нажмите «Проверить в VirusTotal»", page.vt_status_label.text())
        self.assertEqual(page.c_vt.value.text(), "—")
        self.assertEqual(page.c_vt.hint.text(), "Нажмите «Проверить в VirusTotal» (поиск по SHA-256)")
        self.assertIsNone(page.vt_report)
        self.assertEqual(page.report_view.toPlainText(), base_report)
        self.assertTrue(page.vt_btn.isEnabled())
        self.assertTrue(page.check_btn.isEnabled())
        self.assertFalse(page.stop_btn.isEnabled())
        self.assertTrue(page.progress.isHidden())
        self.assertIsNone(page._task)

        with mock.patch.object(virustotal, "lookup_file", side_effect=virustotal.VirusTotalCancelled()):
            page.check_virustotal()
            self._wait_idle(page)
        self.assertEqual(page._vt_note, "Запрос к VirusTotal отменён.")
        self.assertEqual(page.banner.objectName(), "infoBanner")
        self.assertEqual(page.banner.text(), "Запрос к VirusTotal отменён.")
        self.assertEqual(main.toasts[-1], ("Запрос к VirusTotal отменён", "info"))
        self.assertTrue(page.vt_status_label.text().startswith("Запрос к VirusTotal отменён.\n"))
        self.assertIsNone(page.vt_report)
        self.assertTrue(page.vt_btn.isEnabled())

        with mock.patch.object(virustotal, "lookup_file", side_effect=RuntimeError("boom")):
            page.check_virustotal()
            self._wait_idle(page)
        self.assertEqual(page._vt_note, "Ошибка VirusTotal: непредвиденная ошибка: boom")
        self.assertEqual(page.banner.objectName(), "warningBanner")
        self.assertEqual(page.banner.text(), "VirusTotal: непредвиденная ошибка: boom")
        self.assertEqual(main.toasts[-1], ("VirusTotal: непредвиденная ошибка: boom", "bad"))
        self.assertTrue(page.vt_status_label.text().startswith("Ошибка VirusTotal: непредвиденная ошибка: boom\n"))
        self.assertIsNone(page.vt_report)
        self.assertTrue(page.vt_btn.isEnabled())
        self.assertTrue(page.check_btn.isEnabled())
        self.assertTrue(page.progress.isHidden())

        # A successful retry clears the previous error state.
        vt = _vt_report(sha, undetected=10)
        with mock.patch.object(virustotal, "lookup_file", return_value=vt):
            page.check_virustotal()
            self._wait_idle(page)
        self.assertEqual(page._vt_note, "")
        self.assertEqual(page.banner.objectName(), "infoBanner")
        self.assertEqual(page.banner.text(),
                         "VirusTotal: обнаружений нет (0 из 10). Источник: поиск по SHA-256, файл не передавался.")
        self.assertIs(page.vt_report, vt)
        self.assertEqual(page.c_vt.value.text(), "0 из 10")
        self.assertIn("--- VirusTotal (virustotal.com) ---", page.report_view.toPlainText())
        self.assertNotIn("Ошибка VirusTotal", page.vt_status_label.text())

    def test_vt_not_found_confirm_reject(self):
        main, page, path = self._checked_file_page("unknown.bin", b"not in vt database", cfg={})
        main.config["virustotal_api_key"] = VT_KEY
        page._refresh_vt_ui()
        report = page.last_result
        sha = report["hashes"]["sha256"]
        confirm_calls = []

        def fake_confirm(parent, title, text, ok_text="", danger=False, detail=""):
            confirm_calls.append({
                "parent": parent, "title": title, "text": text, "ok_text": ok_text, "danger": danger,
                "detail": detail, "banner": page.banner.text(), "banner_obj": page.banner.objectName(),
            })
            return False

        with mock.patch.object(filecheck_page_module, "confirm", side_effect=fake_confirm), \
                mock.patch.object(virustotal, "lookup_file", return_value=None) as lookup_mock, \
                mock.patch.object(virustotal, "upload_file") as upload_mock:
            page.check_virustotal()
            self._wait_until(lambda: confirm_calls and page._task is None and not page._loading)
            self._wait_until(lambda: "отменена" in page._vt_note)
        lookup_mock.assert_called_once()
        upload_mock.assert_not_called()
        self.assertEqual(len(confirm_calls), 1)
        call = confirm_calls[0]
        self.assertIs(call["parent"], page)
        self.assertEqual(call["title"], "Загрузка файла в VirusTotal")
        self.assertEqual(call["text"], "Файл «unknown.bin» отсутствует в базе VirusTotal. Загрузить его для проверки?")
        self.assertEqual(call["ok_text"], "Загрузить в VirusTotal")
        self.assertIs(call["danger"], True)
        self.assertIn(f"({report['size_human']}, SHA-256 {sha[:16]}…)", call["detail"])
        self.assertIn("стороннему сервису virustotal.com", call["detail"])
        self.assertIn("Не загружайте файлы с личными, коммерческими или секретными данными", call["detail"])
        self.assertIn("Если отказаться, файл никуда не отправляется.", call["detail"])
        self.assertEqual(call["banner"], "Файл отсутствует в базе VirusTotal — ожидается подтверждение загрузки…")
        self.assertEqual(call["banner_obj"], "infoBanner")
        self.assertEqual(page._vt_note,
                         "Файл отсутствует в базе VirusTotal. Загрузка отменена — содержимое файла не передавалось.")
        self.assertEqual(page.banner.objectName(), "infoBanner")
        self.assertEqual(page.banner.text(), "VirusTotal: загрузка отменена — файл не передавался.")
        self.assertEqual(main.toasts[-1], ("Загрузка в VirusTotal отменена", "info"))
        self.assertFalse(page._pending_upload)
        self.assertIsNone(page.vt_report)
        self.assertEqual(page.c_vt.hint.text(), "Нажмите «Проверить в VirusTotal» (поиск по SHA-256)")
        self.assertIn("Файл отсутствует в базе VirusTotal. Загрузка отменена", page.vt_status_label.text())
        self.assertNotIn("VirusTotal (virustotal.com)", page.report_view.toPlainText())
        self.assertTrue(page.check_btn.isEnabled())
        self.assertTrue(page.vt_btn.isEnabled())


# ---------------------------------------------------------------------------
# FileCheckPage: helper functions, report copy / save / show in folder
# ---------------------------------------------------------------------------

class FileCheckPageExportTests(FileCheckPageTestBase):
    def test_formatting_helpers(self):
        self.assertEqual(filecheck_page_module._fmt_int(1234567), "1 234 567")
        self.assertEqual(filecheck_page_module._fmt_int(0), "0")
        self.assertEqual(filecheck_page_module._short_size(512), "512 Б")
        self.assertEqual(filecheck_page_module._short_size(1536), "1,5 КБ")
        self.assertEqual(filecheck_page_module._short_size(1024 * 1024), "1,0 МБ")
        self.assertEqual(filecheck_page_module._short_size(0), "0 Б")
        short = r"C:\short\file.txt"
        self.assertEqual(filecheck_page_module._short_path(short), short)
        long_path = "C:\\" + ("папка\\" * 40) + "file.bin"
        cut = filecheck_page_module._short_path(long_path, limit=60)
        self.assertLessEqual(len(cut), 60)
        self.assertIn("…", cut)
        self.assertTrue(cut.startswith("C:\\папка"))
        self.assertTrue(cut.endswith("file.bin"))
        self.assertEqual(filecheck_page_module._short_path("x" * 60, limit=60), "x" * 60)

    def test_copy_save_show_without_report(self):
        main, page = self._make_page()
        page.copy_report()
        self.assertEqual(main.toasts[-1], ("Отчёт ещё не сформирован", "warn"))
        page.save_report()
        self.assertEqual(main.toasts[-1], ("Отчёт ещё не сформирован", "warn"))
        with mock.patch.object(filecheck_page_module.QFileDialog, "getSaveFileName") as dlg:
            page.save_report()
        dlg.assert_not_called()
        with mock.patch.object(winapi, "open_file_location") as ofl, mock.patch.object(winapi, "open_folder") as of:
            page.show_in_folder()
        ofl.assert_not_called()
        of.assert_not_called()
        self.assertEqual(main.toasts, [("Отчёт ещё не сформирован", "warn")] * 3)

        # A result without a path is ignored by show_in_folder().
        page.last_result = {"kind": "file", "path": "", "verdict": "clean"}
        with mock.patch.object(winapi, "open_file_location") as ofl:
            page.show_in_folder()
        ofl.assert_not_called()

    def test_copy_report_clipboard_failure(self):
        main, page, _path = self._checked_file_page("clip.txt", b"clipboard content")
        expected = page.report_view.toPlainText()
        page.copy_report()
        self.assertEqual(main.toasts[-1], ("Отчёт скопирован в буфер обмена", "ok"))
        self.assertEqual(QApplication.clipboard().text(), expected)
        with mock.patch.object(filecheck_page_module.QApplication, "clipboard", return_value=None):
            page.copy_report()
        self.assertEqual(main.toasts[-1], ("Буфер обмена недоступен", "bad"))

    def test_save_report_txt_and_json_filters(self):
        path = self._write("report_file.txt", b"save me")
        main, page = self._make_page()
        self._run_check(page, path)
        expected_text = page.report_view.toPlainText()
        expected_json = json.loads(filecheck.report_to_json(page.last_result))

        # Default filename points at the source directory; no extension -> .txt for the text filter.
        target = self.work / "saved_no_ext"
        with mock.patch.object(filecheck_page_module.QFileDialog, "getSaveFileName",
                               return_value=(str(target), "Текстовый отчёт (*.txt)")) as dlg:
            page.save_report()
        args = dlg.call_args.args
        self.assertIs(args[0], page)
        self.assertEqual(args[1], "Сохранить отчёт")
        self.assertEqual(args[2], os.path.join(str(self.work), "totalityX_отчёт_report_file.txt"))
        self.assertEqual(args[3], "Текстовый отчёт (*.txt);;JSON (*.json)")
        txt_file = self.work / "saved_no_ext.txt"
        raw = txt_file.read_bytes()
        self.assertIn(b"\r\n", raw)
        self.assertEqual(raw.replace(b"\r\n", b"").count(b"\n"), 0)
        self.assertEqual(raw.decode("utf-8").replace("\r\n", "\n"), expected_text)
        self.assertEqual(main.toasts[-1], ("Отчёт сохранён: saved_no_ext.txt", "ok"))
        self.assertFalse((self.work / "saved_no_ext.json").exists())

        # No extension with the JSON filter -> .json with parsed content.
        target_json = self.work / "saved_json_no_ext"
        with mock.patch.object(filecheck_page_module.QFileDialog, "getSaveFileName",
                               return_value=(str(target_json), "JSON (*.json)")):
            page.save_report()
        parsed = json.loads((self.work / "saved_json_no_ext.json").read_text(encoding="utf-8"))
        self.assertEqual(parsed, expected_json)
        self.assertEqual(main.toasts[-1], ("Отчёт сохранён: saved_json_no_ext.json", "ok"))

        # Explicit .json extension writes JSON regardless of the selected filter.
        json_file = self.work / "explicit.JSON"
        with mock.patch.object(filecheck_page_module.QFileDialog, "getSaveFileName",
                               return_value=(str(json_file), "Текстовый отчёт (*.txt)")):
            page.save_report()
        parsed = json.loads(json_file.read_text(encoding="utf-8"))
        self.assertEqual(parsed["kind"], "file")
        self.assertTrue(json_file.exists())

        # Cancelled dialog writes nothing.
        before = sorted(p.name for p in self.work.iterdir())
        with mock.patch.object(filecheck_page_module.QFileDialog, "getSaveFileName", return_value=("", "")):
            page.save_report()
        self.assertEqual(sorted(p.name for p in self.work.iterdir()), before)

        # Write error is reported as a toast and does not raise.
        with mock.patch.object(filecheck_page_module.QFileDialog, "getSaveFileName",
                               return_value=(str(self.work / "denied.txt"), "Текстовый отчёт (*.txt)")), \
                mock.patch("builtins.open", side_effect=PermissionError("нет доступа")):
            page.save_report()
        self.assertEqual(main.toasts[-1][0], "Не удалось сохранить отчёт: нет доступа")
        self.assertEqual(main.toasts[-1][1], "bad")

    def test_folder_export_uses_selected_row_and_show_in_folder(self):
        threat_data = b"folder export threat"
        self._hash_rule(threat_data, "export_hash", "Экспорт-угроза")
        root = self.work / "exp_dir"
        clean = self._write("exp_dir/a_clean.txt", b"clean export")
        self._write("exp_dir/b_bad.bin", threat_data)
        main, page = self._make_page({"virustotal_api_key": VT_KEY})
        self._run_check(page, root)
        # Auto-selected the flagged row; export matches that file's report.
        json_path = self.work / "folder_selected.json"
        with mock.patch.object(filecheck_page_module.QFileDialog, "getSaveFileName",
                               return_value=(str(json_path), "JSON (*.json)")):
            page.save_report()
        parsed = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(parsed["kind"], "file")
        self.assertEqual(parsed["name"], "b_bad.bin")
        self.assertEqual(parsed["verdict"], "threat")
        self.assertNotIn("virustotal", parsed)
        self.assertEqual(main.toasts[-1], ("Отчёт сохранён: folder_selected.json", "ok"))

        # Selecting the clean row exports the clean file instead.
        page.files_table.selectRow(0)
        page.copy_report()
        self.assertIn("Вердикт: ЧИСТО", QApplication.clipboard().text())
        self.assertIn("a_clean.txt", QApplication.clipboard().text())
        self.assertNotIn("Экспорт-угроза", QApplication.clipboard().text())
        # A selected file gets its own default filename, still in the folder's directory.
        with mock.patch.object(filecheck_page_module.QFileDialog, "getSaveFileName",
                               return_value=("", "JSON (*.json)")) as dlg_sel:
            page.save_report()
        self.assertEqual(
            os.path.normcase(dlg_sel.call_args.args[2]),
            os.path.normcase(os.path.join(str(clean.parent), "totalityX_отчёт_a_clean.txt")),
        )

        # Folder "show in folder" opens the folder, not the file location.
        with mock.patch.object(winapi, "open_folder") as of, mock.patch.object(winapi, "open_file_location") as ofl:
            page.show_in_folder()
        of.assert_called_once()
        self.assertEqual(os.path.normcase(of.call_args.args[0]), os.path.normcase(str(root)))
        ofl.assert_not_called()

        # Single-file result uses open_file_location; errors become toasts.
        main2, page2 = self._make_page()
        file_path = self._write("single_show.txt", b"show me")
        self._run_check(page2, file_path)
        with mock.patch.object(winapi, "open_file_location") as ofl2, mock.patch.object(winapi, "open_folder") as of2:
            page2.show_in_folder()
        ofl2.assert_called_once_with(os.path.abspath(str(file_path)))
        of2.assert_not_called()
        with mock.patch.object(winapi, "open_file_location", side_effect=OSError("проводник недоступен")):
            page2.show_in_folder()
        self.assertEqual(main2.toasts[-1], ("Не удалось открыть папку: проводник недоступен", "bad"))

        # Folder result: clicking the same export path defaults include the folder stem.
        main3, page3 = self._make_page()
        empty_dir = self.work / "show_empty"
        empty_dir.mkdir()
        self._run_check(page3, empty_dir)
        with mock.patch.object(winapi, "open_folder") as of3:
            page3.show_in_folder()
        of3.assert_called_once_with(os.path.abspath(str(empty_dir)))
        with mock.patch.object(filecheck_page_module.QFileDialog, "getSaveFileName",
                               return_value=("", "")) as dlg3:
            page3.save_report()
        self.assertEqual(os.path.basename(dlg3.call_args.args[2]), "totalityX_отчёт_папки_show_empty.txt")


# ---------------------------------------------------------------------------
# FileCheckPage: VirusTotal upload confirmation and progress
# ---------------------------------------------------------------------------

class FileCheckPageUploadTests(FileCheckPageTestBase):
    def test_vt_upload_accepted_with_upload_and_poll_progress(self):
        data = b"x" * 128
        main, page, path = self._checked_file_page("upload.bin", data)
        sha = page.last_result["hashes"]["sha256"]
        upload_started = threading.Event()
        release_upload = threading.Event()
        poll_started = threading.Event()
        release_poll = threading.Event()
        self.addCleanup(release_upload.set)
        self.addCleanup(release_poll.set)
        confirm_calls = []

        def fake_confirm(parent, title, text, ok_text="", danger=False, detail=""):
            confirm_calls.append((parent, title, text, ok_text, danger, detail))
            return True

        def fake_upload(key, file_path, progress=None, cancel=None):
            if progress is not None:
                progress(64, 128)
            upload_started.set()
            release_upload.wait(5.0)
            return {"analysis_id": "an-123", "sha256": sha, "size": len(data)}

        def fake_wait(key, analysis_id, sha256="", progress=None, cancel=None):
            if progress is not None:
                progress({"polls": 2, "elapsed": 30.0, "status": "polling"})
            poll_started.set()
            release_poll.wait(5.0)
            return _vt_report(sha, malicious=1, undetected=9, source="upload")

        with mock.patch.object(filecheck_page_module, "confirm", side_effect=fake_confirm), \
                mock.patch.object(virustotal, "lookup_file", return_value=None) as lookup_mock, \
                mock.patch.object(virustotal, "upload_file", side_effect=fake_upload) as upload_mock, \
                mock.patch.object(virustotal, "wait_for_analysis", side_effect=fake_wait) as wait_mock:
            page.check_virustotal()
            self._wait_until(lambda: upload_started.is_set())
            self._wait_until(lambda: "Загрузка файла в VirusTotal… 50%" in page.banner.text())
            self.assertEqual(len(confirm_calls), 1)
            c_parent, c_title, c_text, c_ok, c_danger, c_detail = confirm_calls[0]
            self.assertIs(c_parent, page)
            self.assertEqual(c_title, "Загрузка файла в VirusTotal")
            self.assertEqual(c_text, "Файл «upload.bin» отсутствует в базе VirusTotal. Загрузить его для проверки?")
            self.assertEqual(c_ok, "Загрузить в VirusTotal")
            self.assertIs(c_danger, True)
            self.assertIn("128 байт", c_detail)
            self.assertIn(f"SHA-256 {sha[:16]}…", c_detail)
            # During upload the page is busy, the progress bar is determinate and shows bytes.
            self.assertEqual(page._task, "vt")
            self.assertTrue(page._loading)
            self.assertFalse(page.progress.isHidden())
            self.assertEqual((page.progress.minimum(), page.progress.maximum()), (0, 100))
            self.assertEqual(page.progress.value(), 50)
            self.assertEqual(page.banner.objectName(), "infoBanner")
            self.assertEqual(page.banner.text(), "Загрузка файла в VirusTotal… 50% (64 Б из 128 Б)")
            self.assertEqual(page.status_label.text(), "Отправка содержимого файла в VirusTotal…")
            self.assertFalse(page.check_btn.isEnabled())
            self.assertTrue(page.stop_btn.isEnabled())
            self.assertFalse(page.vt_btn.isEnabled())
            self.assertEqual(page.c_vt.value.text(), "—")
            self.assertNotIn("--- VirusTotal (virustotal.com) ---", page.report_view.toPlainText())
            self.assertTrue(page._pending_upload is False)
            upload_mock.assert_called_once()
            self.assertEqual(lookup_mock.call_count, 1)
            self.assertEqual(wait_mock.call_count, 0)

            release_upload.set()
            self._wait_until(lambda: poll_started.is_set())
            self._wait_until(lambda: "VirusTotal анализирует файл… прошло 30 с · опрос 2" in page.banner.text())
            self.assertEqual((page.progress.minimum(), page.progress.maximum()), (0, 0))
            self.assertFalse(page.progress.isHidden())
            self.assertEqual(page.banner.objectName(), "infoBanner")
            self.assertEqual(page.status_label.text(),
                             "Ожидание завершения анализа в VirusTotal… (обычно 15–60 секунд)")
            self.assertTrue(page.stop_btn.isEnabled())
            self.assertFalse(page.check_btn.isEnabled())
            wait_mock.assert_called_once()
            w_args, w_kwargs = wait_mock.call_args
            self.assertEqual(w_args, (VT_KEY, "an-123", sha))

            release_poll.set()
            self._wait_idle(page)

        u_args, u_kwargs = upload_mock.call_args
        self.assertEqual(u_args[0], VT_KEY)
        self.assertEqual(os.path.normcase(os.path.abspath(u_args[1])),
                         os.path.normcase(os.path.abspath(str(path))))
        self.assertIsInstance(u_kwargs["cancel"], threading.Event)
        self.assertTrue(callable(u_kwargs["progress"]))
        self.assertIsInstance(w_kwargs["cancel"], threading.Event)
        self.assertTrue(callable(w_kwargs["progress"]))
        self.assertFalse(page._pending_upload)
        self.assertEqual(page._vt_note, "")
        self.assertIsNone(page._task)
        self.assertFalse(page._loading)
        self.assertIsNotNone(page.vt_report)
        self.assertEqual(page.vt_report["source"], "upload")
        self.assertEqual(page.banner.objectName(), "warningBanner")
        self.assertEqual(
            page.banner.text(),
            "VirusTotal: файл обнаружен в 1 из 10 антивирусов (вредоносных: 1, подозрительных: 0). "
            "Источник: файл загружен в VirusTotal.",
        )
        self.assertEqual(main.toasts[-1], ("VirusTotal: обнаружений 1 из 10", "bad"))
        self.assertEqual(page.c_vt.value.text(), "1 из 10")
        self.assertEqual(page.c_vt.pill.text(), "угроза")
        self.assertEqual(page.c_vt.pill.property("tone"), "bad")
        self.assertEqual(page.c_vt.hint.text(),
                         "Вредоносных: 1 · подозрительных: 0 · движков: 10 · источник: загрузка файла")
        self.assertIn("обнаружений (источник: файл загружен в VirusTotal)", page.vt_status_label.text())
        text = page.report_view.toPlainText()
        self.assertIn("--- VirusTotal (virustotal.com) ---", text)
        self.assertIn("Источник: файл загружен в VirusTotal и проанализирован", text)
        self.assertIn("[Вредоносное] EngineM0 1.0, базы 20261222: Trojan.Test0", text)
        self.assertTrue(page.progress.isHidden())
        self.assertTrue(page.status_label.isHidden())
        self.assertTrue(page.check_btn.isEnabled())
        self.assertFalse(page.stop_btn.isEnabled())
        self.assertEqual(page.stop_btn.text(), "Остановить")
        self.assertTrue(page.vt_btn.isEnabled())
        self.assertTrue(page.vt_open_btn.isEnabled())
        self.assertEqual(page.c_vt.value.styleSheet(), f"color: {filecheck_page_module.COLOR_BAD};")

    def test_vt_upload_too_large_is_rejected_before_confirm(self):
        other = self._write("plain_note.txt", b"note")
        main, page, _path = self._checked_file_page("big.bin", b"y" * 600)
        self.assertNotEqual(main.config["virustotal_api_key"], "")
        confirm_calls = []
        with mock.patch.object(filecheck_page_module, "confirm",
                               side_effect=lambda *a, **k: confirm_calls.append((a, k)) or True), \
                mock.patch.object(virustotal, "MAX_UPLOAD_BYTES", 512), \
                mock.patch.object(virustotal, "lookup_file", return_value=None), \
                mock.patch.object(virustotal, "upload_file") as upload_mock:
            page.check_virustotal()
            self._wait_until(lambda: page._vt_note.startswith("Ошибка VirusTotal:"))
            self._wait_idle(page)
        self.assertEqual(confirm_calls, [])
        upload_mock.assert_not_called()
        self.assertEqual(
            page._vt_note,
            "Ошибка VirusTotal: Файл «big.bin» отсутствует в базе VirusTotal, а его размер (600 байт) превышает "
            "лимит публичного API (0 МБ) — загрузка невозможна.",
        )
        self.assertEqual(page.banner.objectName(), "warningBanner")
        self.assertEqual(
            page.banner.text(),
            "VirusTotal: Файл «big.bin» отсутствует в базе VirusTotal, а его размер (600 байт) превышает лимит "
            "публичного API (0 МБ) — загрузка невозможна.",
        )
        self.assertEqual(main.toasts[-1][1], "bad")
        self.assertTrue(main.toasts[-1][0].startswith("VirusTotal: Файл «big.bin» отсутствует"))
        self.assertTrue(page.vt_status_label.text().startswith(
            "Ошибка VirusTotal: Файл «big.bin» отсутствует в базе VirusTotal"))
        self.assertFalse(page._pending_upload)
        self.assertIsNone(page.vt_report)
        self.assertEqual(page.c_vt.value.text(), "—")
        self.assertEqual(page.c_vt.hint.text(), "Нажмите «Проверить в VirusTotal» (поиск по SHA-256)")
        self.assertTrue(page.vt_btn.isEnabled())
        self.assertTrue(page.check_btn.isEnabled())
        self.assertFalse(page.stop_btn.isEnabled())
        self.assertNotIn("--- VirusTotal (virustotal.com) ---", page.report_view.toPlainText())
        # Sanity: the page still points at the checked file, not at the other one.
        self.assertNotEqual(page.path_edit.text(), str(other))
        self.assertIsNone(page._task)


class FileCheckPageUploadEdgeTests(FileCheckPageTestBase):
    def _wait_final(self, page, predicate):
        self._wait_until(lambda: predicate() and not page._loading and page._task is None
                         and not any(w.isRunning() for w in list(getattr(page, "_tx_workers", []))))

    def test_vt_upload_file_id_fallback_and_not_ready(self):
        # Upload returns only file_id: the page re-checks the database and marks source as upload.
        main, page, _path = self._checked_file_page("fallback.bin", b"fallback data")
        sha = page.last_result["hashes"]["sha256"]
        found = _vt_report(sha, undetected=10)
        confirm_calls = []

        def confirm_true(*args, **kwargs):
            confirm_calls.append((args, kwargs))
            return True

        with mock.patch.object(filecheck_page_module, "confirm", side_effect=confirm_true), \
                mock.patch.object(virustotal, "lookup_file", side_effect=[None, found]) as lookup_mock, \
                mock.patch.object(virustotal, "upload_file", return_value={"file_id": "f-1"}) as upload_mock, \
                mock.patch.object(virustotal, "wait_for_analysis") as wait_mock:
            page.check_virustotal()
            self._wait_final(page, lambda: page.vt_report is not None)
            self.assertEqual(len(confirm_calls), 1)
            self.assertEqual(lookup_mock.call_count, 2)
            self.assertEqual(lookup_mock.call_args_list[1].args, (VT_KEY, sha))
            upload_mock.assert_called_once()
            wait_mock.assert_not_called()
        self.assertIs(page.vt_report, found)
        self.assertEqual(page.vt_report["source"], "upload")
        self.assertEqual(page.banner.objectName(), "infoBanner")
        self.assertEqual(
            page.banner.text(),
            "VirusTotal: обнаружений нет (0 из 10). Источник: файл загружен в VirusTotal.",
        )
        self.assertEqual(main.toasts[-1], ("VirusTotal: обнаружений нет (0 из 10)", "ok"))
        self.assertEqual(page.c_vt.value.text(), "0 из 10")
        self.assertEqual(page.c_vt.pill.text(), "чисто")
        self.assertEqual(page.c_vt.pill.property("tone"), "ok")
        self.assertEqual(page.c_vt.hint.text(),
                         "Вредоносных: 0 · подозрительных: 0 · движков: 10 · источник: загрузка файла")
        self.assertIn("Источник: файл загружен в VirusTotal и проанализирован", page.report_view.toPlainText())
        self.assertTrue(page.vt_btn.isEnabled())
        self.assertTrue(page.check_btn.isEnabled())
        self.assertFalse(page.stop_btn.isEnabled())
        self.assertTrue(page.progress.isHidden())
        self.assertTrue(page.status_label.isHidden())
        self.assertFalse(page._pending_upload)
        self.assertEqual(page._vt_note, "")

        # Same fallback, but the report is not available yet.
        main2, page2, _ = self._checked_file_page("fallback2.bin", b"fallback data 2")
        with mock.patch.object(filecheck_page_module, "confirm", return_value=True), \
                mock.patch.object(virustotal, "lookup_file", side_effect=[None, None]) as lookup_mock2, \
                mock.patch.object(virustotal, "upload_file", return_value={"file_id": "f-2"}), \
                mock.patch.object(virustotal, "wait_for_analysis") as wait_mock2:
            page2.check_virustotal()
            self._wait_final(page2, lambda: page2._vt_note.startswith("Ошибка VirusTotal:"))
        self.assertEqual(
            page2._vt_note,
            "Ошибка VirusTotal: Файл загружен, но отчёт VirusTotal ещё не готов. Повторите проверку позже.",
        )
        self.assertEqual(
            page2.banner.text(),
            "VirusTotal: Файл загружен, но отчёт VirusTotal ещё не готов. Повторите проверку позже.",
        )
        self.assertEqual(page2.banner.objectName(), "warningBanner")
        self.assertEqual(main2.toasts[-1][1], "bad")
        self.assertTrue(page2.vt_status_label.text().startswith("Ошибка VirusTotal: Файл загружен"))
        self.assertEqual(lookup_mock2.call_count, 2)
        wait_mock2.assert_not_called()
        self.assertIsNone(page2.vt_report)
        self.assertEqual(page2.c_vt.value.text(), "—")
        self.assertEqual(page2.c_vt.hint.text(), "Нажмите «Проверить в VirusTotal» (поиск по SHA-256)")
        self.assertTrue(page2.vt_btn.isEnabled())
        self.assertTrue(page2.check_btn.isEnabled())
        self.assertNotIn("--- VirusTotal (virustotal.com) ---", page2.report_view.toPlainText())

    def test_vt_upload_missing_ids_and_second_lookup_cancel(self):
        # Neither analysis_id nor file_id -> explicit error.
        main, page, _ = self._checked_file_page("noids.bin", b"no ids payload")
        with mock.patch.object(filecheck_page_module, "confirm", return_value=True), \
                mock.patch.object(virustotal, "lookup_file", return_value=None) as lookup_mock, \
                mock.patch.object(virustotal, "upload_file", return_value={}), \
                mock.patch.object(virustotal, "wait_for_analysis") as wait_mock:
            page.check_virustotal()
            self._wait_final(page, lambda: page._vt_note.startswith("Ошибка VirusTotal:"))
        self.assertEqual(page._vt_note, "Ошибка VirusTotal: VirusTotal не вернул идентификатор проверки файла.")
        self.assertEqual(page.banner.text(), "VirusTotal: VirusTotal не вернул идентификатор проверки файла.")
        self.assertEqual(page.banner.objectName(), "warningBanner")
        self.assertEqual(main.toasts[-1], ("VirusTotal: VirusTotal не вернул идентификатор проверки файла.", "bad"))
        self.assertEqual(lookup_mock.call_count, 1)
        wait_mock.assert_not_called()
        self.assertIsNone(page.vt_report)
        self.assertTrue(page.vt_btn.isEnabled())
        self.assertTrue(page.check_btn.isEnabled())
        self.assertTrue(page.progress.isHidden())

        # Second lookup (file_id fallback) is cancelled by the user.
        main2, page2, _ = self._checked_file_page("fallback3.bin", b"fallback data 3")
        with mock.patch.object(filecheck_page_module, "confirm", return_value=True), \
                mock.patch.object(virustotal, "lookup_file", side_effect=[None, virustotal.VirusTotalCancelled()]) as lookup_mock2, \
                mock.patch.object(virustotal, "upload_file", return_value={"file_id": "f-3"}), \
                mock.patch.object(virustotal, "wait_for_analysis") as wait_mock2:
            page2.check_virustotal()
            self._wait_final(page2, lambda: page2._vt_note == "Запрос к VirusTotal отменён.")
        self.assertEqual(lookup_mock2.call_count, 2)
        wait_mock2.assert_not_called()
        self.assertEqual(page2.banner.objectName(), "infoBanner")
        self.assertEqual(page2.banner.text(), "Запрос к VirusTotal отменён.")
        self.assertEqual(main2.toasts[-1], ("Запрос к VirusTotal отменён", "info"))
        self.assertTrue(page2.vt_status_label.text().startswith("Запрос к VirusTotal отменён.\n"))
        self.assertIsNone(page2.vt_report)
        self.assertTrue(page2.vt_btn.isEnabled())
        self.assertTrue(page2.check_btn.isEnabled())
        self.assertFalse(page2.stop_btn.isEnabled())
        self.assertTrue(page2.progress.isHidden())

    def test_vt_upload_worker_errors_and_poll_cancel(self):
        # upload_file raises VirusTotalCancelled.
        main, page, _ = self._checked_file_page("errcancel.bin", b"upload cancel")
        with mock.patch.object(filecheck_page_module, "confirm", return_value=True), \
                mock.patch.object(virustotal, "lookup_file", return_value=None), \
                mock.patch.object(virustotal, "upload_file", side_effect=virustotal.VirusTotalCancelled()):
            page.check_virustotal()
            self._wait_final(page, lambda: page._vt_note == "Запрос к VirusTotal отменён.")
        self.assertEqual(page.banner.objectName(), "infoBanner")
        self.assertEqual(page.banner.text(), "Запрос к VirusTotal отменён.")
        self.assertEqual(main.toasts[-1], ("Запрос к VirusTotal отменён", "info"))
        self.assertIsNone(page.vt_report)
        self.assertTrue(page.vt_btn.isEnabled())
        self.assertTrue(page.check_btn.isEnabled())
        self.assertFalse(page.stop_btn.isEnabled())
        self.assertTrue(page.progress.isHidden())
        self.assertTrue(page.status_label.isHidden())
        self.assertFalse(page._pending_upload)

        # upload_file raises an unexpected exception -> on_error -> unexpected error note.
        main2, page2, _ = self._checked_file_page("errcrash.bin", b"upload crash")
        with mock.patch.object(filecheck_page_module, "confirm", return_value=True), \
                mock.patch.object(virustotal, "lookup_file", return_value=None), \
                mock.patch.object(virustotal, "upload_file", side_effect=RuntimeError("boom")):
            page2.check_virustotal()
            self._wait_final(page2, lambda: page2._vt_note.startswith("Ошибка VirusTotal:"))
        self.assertEqual(page2._vt_note, "Ошибка VirusTotal: непредвиденная ошибка: boom")
        self.assertEqual(page2.banner.objectName(), "warningBanner")
        self.assertEqual(page2.banner.text(), "VirusTotal: непредвиденная ошибка: boom")
        self.assertEqual(main2.toasts[-1], ("VirusTotal: непредвиденная ошибка: boom", "bad"))
        self.assertTrue(page2.vt_status_label.text().startswith("Ошибка VirusTotal: непредвиденная ошибка: boom\n"))
        self.assertIsNone(page2.vt_report)
        self.assertTrue(page2.vt_btn.isEnabled())
        self.assertTrue(page2.check_btn.isEnabled())
        self.assertFalse(page2.stop_btn.isEnabled())
        self.assertTrue(page2.progress.isHidden())
        self.assertFalse(page2._pending_upload)
        self.assertNotIn("--- VirusTotal (virustotal.com) ---", page2.report_view.toPlainText())

        # wait_for_analysis raises VirusTotalCancelled.
        main3, page3, _ = self._checked_file_page("pollcancel.bin", b"poll cancel")
        with mock.patch.object(filecheck_page_module, "confirm", return_value=True), \
                mock.patch.object(virustotal, "lookup_file", return_value=None), \
                mock.patch.object(virustotal, "upload_file", return_value={"analysis_id": "an-cancel"}), \
                mock.patch.object(virustotal, "wait_for_analysis", side_effect=virustotal.VirusTotalCancelled()):
            page3.check_virustotal()
            self._wait_final(page3, lambda: page3._vt_note == "Запрос к VirusTotal отменён.")
        self.assertEqual(page3.banner.objectName(), "infoBanner")
        self.assertEqual(page3.banner.text(), "Запрос к VirusTotal отменён.")
        self.assertEqual(main3.toasts[-1], ("Запрос к VirusTotal отменён", "info"))
        self.assertIsNone(page3.vt_report)
        self.assertTrue(page3.vt_btn.isEnabled())
        self.assertTrue(page3.check_btn.isEnabled())
        self.assertTrue(page3.progress.isHidden())

    def test_confirm_and_upload_guards(self):
        main, page, path = self._checked_file_page("guard.bin", b"guard payload")
        other = self._write("guard_other.bin", b"other")
        with mock.patch.object(filecheck_page_module, "confirm", return_value=True) as confirm_mock, \
                mock.patch.object(virustotal, "upload_file") as upload_mock, \
                mock.patch.object(virustotal, "lookup_file") as lookup_mock:
            # Not pending -> no confirmation.
            page._pending_upload = False
            page._confirm_and_upload()
            confirm_mock.assert_not_called()
            # Busy (loading) -> pending flag stays set, nothing happens.
            page._pending_upload = True
            page._loading = True
            page._confirm_and_upload()
            self.assertTrue(page._pending_upload)
            confirm_mock.assert_not_called()
            page._loading = False
            # Busy (task) -> same.
            page._task = "vt"
            page._confirm_and_upload()
            self.assertTrue(page._pending_upload)
            confirm_mock.assert_not_called()
            page._task = None
            # Key was removed from settings -> drop the pending upload.
            main.config["virustotal_api_key"] = ""
            page._confirm_and_upload()
            self.assertFalse(page._pending_upload)
            confirm_mock.assert_not_called()
            self.assertTrue(page.vt_btn.isHidden())
            main.config["virustotal_api_key"] = VT_KEY
            page._refresh_vt_ui()
            # Path was edited to a different file -> stale confirmation is dropped.
            page._pending_upload = True
            page.path_edit.setText(str(other))
            page._confirm_and_upload()
            self.assertFalse(page._pending_upload)
            confirm_mock.assert_not_called()
            page.path_edit.setText(str(path))
            # No report at all -> dropped.
            saved_result = page.last_result
            page.last_result = {}
            page._pending_upload = True
            page._confirm_and_upload()
            self.assertFalse(page._pending_upload)
            confirm_mock.assert_not_called()
            page.last_result = saved_result
            # Real confirmation, declined -> note/banner/toast, no upload.
            page._pending_upload = True
            confirm_mock.return_value = False
            page._confirm_and_upload()
            confirm_mock.assert_called_once()
            self.assertFalse(page._pending_upload)
            self.assertEqual(
                page._vt_note,
                "Файл отсутствует в базе VirusTotal. Загрузка отменена — содержимое файла не передавалось.",
            )
            self.assertEqual(page.banner.objectName(), "infoBanner")
            self.assertEqual(page.banner.text(), "VirusTotal: загрузка отменена — файл не передавался.")
            self.assertEqual(main.toasts[-1], ("Загрузка в VirusTotal отменена", "info"))
            upload_mock.assert_not_called()
            lookup_mock.assert_not_called()
            self.assertIsNone(page._task)
            self.assertFalse(page._loading)
        # confirm_mock call signature points at the checked file.
        c_args, c_kwargs = confirm_mock.call_args
        self.assertIs(c_args[0], page)
        self.assertEqual(c_args[1], "Загрузка файла в VirusTotal")
        self.assertEqual(c_args[2], "Файл «guard.bin» отсутствует в базе VirusTotal. Загрузить его для проверки?")
        self.assertEqual(c_args[3], "Загрузить в VirusTotal")
        self.assertIs(c_kwargs.get("danger"), True)
        self.assertIn("13 байт", c_kwargs.get("detail", ""))
        self.assertIn("SHA-256", c_kwargs.get("detail", ""))
        self.assertIn("virustotal.com", c_kwargs.get("detail", ""))
        self.assertIn("guard.bin", page.path_edit.text())
        self.assertEqual(os.path.basename(page.path_edit.text()), "guard.bin")

    def test_path_change_clears_vt_note_only_when_idle(self):
        main, page, path = self._checked_file_page("note.bin", b"note payload", cfg={"virustotal_api_key": VT_KEY})
        with mock.patch.object(virustotal, "lookup_file",
                               side_effect=virustotal.VirusTotalError("Сервис недоступен", "network")):
            page.check_virustotal()
            self._wait_idle(page)
        self.assertEqual(page._vt_note, "Ошибка VirusTotal: Сервис недоступен")
        self.assertTrue(page.vt_btn.isEnabled())
        other = self._write("note_other.bin", b"other note payload")
        page.path_edit.setText(str(other))
        self.assertEqual(page._vt_note, "")
        self.assertFalse(page.vt_btn.isEnabled())
        self.assertTrue(page.vt_open_btn.isHidden())
        status = page.vt_status_label.text()
        self.assertNotIn("Ошибка VirusTotal", status)
        self.assertIn("VirusTotal проверяет один файл", status)
        self.assertEqual(page.c_vt.value.text(), "—")
        self.assertEqual(page.c_vt.hint.text(), "Проверьте один файл, чтобы использовать VirusTotal")

        # Restoring the checked path makes VirusTotal available again.
        page.path_edit.setText(str(path))
        self.assertEqual(page._vt_note, "")
        self.assertTrue(page.vt_btn.isEnabled())
        self.assertFalse(page.vt_open_btn.isHidden())
        self.assertIn("Нажмите «Проверить в VirusTotal»", page.vt_status_label.text())
        self.assertEqual(page.c_vt.hint.text(), "Нажмите «Проверить в VirusTotal» (поиск по SHA-256)")

        # While busy, editing the path must not drop the note.
        page._vt_note = "Тестовая заметка"
        page._loading = True
        page.path_edit.setText(str(other))
        self.assertEqual(page._vt_note, "Тестовая заметка")
        self.assertIn("Тестовая заметка", page.vt_status_label.text())
        page._loading = False
        page.path_edit.setText(str(path))  # a real text change while idle clears the note
        self.assertEqual(page._vt_note, "")
        self.assertNotIn("Тестовая заметка", page.vt_status_label.text())


# ---------------------------------------------------------------------------
# FileCheckPage: stopping a running VirusTotal request
# ---------------------------------------------------------------------------

class FileCheckPageVtCancelTests(FileCheckPageTestBase):
    def test_stop_during_vt_lookup_restores_idle_state(self):
        main, page, _path = self._checked_file_page(
            "slowvt.txt", b"slow vt lookup", cfg={"virustotal_api_key": VT_KEY})
        base_text = page.report_view.toPlainText()
        started = threading.Event()
        seen_cancels: list = []

        def slow_lookup(key, sha, cancel=None):
            seen_cancels.append(cancel)
            started.set()
            while not cancel.is_set():
                time.sleep(0.005)
            raise virustotal.VirusTotalCancelled()

        with mock.patch.object(virustotal, "lookup_file", side_effect=slow_lookup):
            page.check_virustotal()
            self._wait_until(lambda: started.is_set() and page._task == "vt")
            self.assertTrue(page._loading)
            self.assertTrue(page.stop_btn.isEnabled())
            self.assertFalse(page.check_btn.isEnabled())
            self.assertFalse(page.vt_btn.isEnabled())
            self.assertFalse(page.progress.isHidden())
            self.assertEqual((page.progress.minimum(), page.progress.maximum()), (0, 0))
            self.assertEqual(page.status_label.text(), "Поиск файла в базе VirusTotal по SHA-256…")
            self.assertEqual(page.banner.text(),
                             "Запрос к VirusTotal: поиск по SHA-256 (файл не передаётся в интернет)…")
            cancel_event = page._cancel
            self.assertIsInstance(cancel_event, threading.Event)
            page._stop()
            self.assertTrue(page._stopping)
            self.assertTrue(cancel_event.is_set())
            self.assertFalse(page.stop_btn.isEnabled())
            self.assertEqual(page.stop_btn.text(), "Остановка…")
            self.assertEqual(page.banner.objectName(), "warningBanner")
            self.assertEqual(page.banner.text(), "Остановка запроса к VirusTotal…")
            self._wait_idle(page)

        self.assertEqual(len(seen_cancels), 1)
        self.assertIs(seen_cancels[0], cancel_event)
        self.assertEqual(page._vt_note, "Запрос к VirusTotal отменён.")
        self.assertEqual(page.banner.objectName(), "infoBanner")
        self.assertEqual(page.banner.text(), "Запрос к VirusTotal отменён.")
        self.assertEqual(main.toasts[-1], ("Запрос к VirusTotal отменён", "info"))
        self.assertTrue(page.vt_status_label.text().startswith("Запрос к VirusTotal отменён.\n"))
        self.assertIsNone(page.vt_report)
        self.assertEqual(page.report_view.toPlainText(), base_text)
        self.assertNotIn("--- VirusTotal (virustotal.com) ---", page.report_view.toPlainText())
        self.assertFalse(page._stopping)
        self.assertIsNone(page._cancel)
        self.assertIsNone(page._task)
        self.assertFalse(page._loading)
        self.assertFalse(page._pending_upload)
        self.assertTrue(page.check_btn.isEnabled())
        self.assertFalse(page.stop_btn.isEnabled())
        self.assertEqual(page.stop_btn.text(), "Остановить")
        self.assertTrue(page.vt_btn.isEnabled())
        self.assertTrue(page.vt_open_btn.isEnabled())
        self.assertTrue(page.progress.isHidden())
        self.assertTrue(page.status_label.isHidden())
        self.assertEqual(page.c_vt.value.text(), "—")
        self.assertEqual(page.c_vt.hint.text(), "Нажмите «Проверить в VirusTotal» (поиск по SHA-256)")

    def test_shutdown_cancels_active_vt_lookup(self):
        main, page, _path = self._checked_file_page(
            "shutdownvt.txt", b"shutdown vt lookup", cfg={"virustotal_api_key": VT_KEY})
        started = threading.Event()

        def slow_lookup(key, sha, cancel=None):
            started.set()
            while not cancel.is_set():
                time.sleep(0.005)
            raise virustotal.VirusTotalCancelled()

        with mock.patch.object(virustotal, "lookup_file", side_effect=slow_lookup):
            page.check_virustotal()
            self._wait_until(lambda: started.is_set() and page._task == "vt")
            cancel_event = page._cancel
            page._pending_upload = True
            page.shutdown(3000)
            self.assertTrue(cancel_event.is_set())
            self.assertFalse(page._pending_upload)
            self.assertTrue(page._stopping)
            workers = list(getattr(page, "_tx_workers", []))
            self.assertFalse(any(w.isRunning() for w in workers))
        # The queued result callbacks arrive once the event loop runs.
        self._wait_idle(page)
        self.assertFalse(page._stopping)
        self.assertIsNone(page._task)
        self.assertIsNone(page._cancel)
        self.assertIsNone(page.vt_report)
        self.assertEqual(page._vt_note, "Запрос к VirusTotal отменён.")
        self.assertEqual(page.banner.objectName(), "infoBanner")
        self.assertEqual(page.banner.text(), "Запрос к VirusTotal отменён.")
        self.assertEqual(main.toasts[-1], ("Запрос к VirusTotal отменён", "info"))
        self.assertTrue(page.check_btn.isEnabled())
        self.assertFalse(page.stop_btn.isEnabled())
        self.assertTrue(page.vt_btn.isEnabled())
        self.assertTrue(page.progress.isHidden())
        self.assertTrue(page.status_label.isHidden())
        # shutdown() on an idle page is harmless.
        page.shutdown(100)


# ---------------------------------------------------------------------------
# Scanner page: «Проверить файл…» button integration
# ---------------------------------------------------------------------------

class ScannerPageFileCheckButtonTests(FileCheckUiTestBase):
    def _wait_until(self, predicate, timeout: float = 8.0, message: str = "Операция не завершилась вовремя"):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            QApplication.processEvents()
            if predicate():
                return
            time.sleep(0.01)
        QApplication.processEvents()
        if not predicate():
            self.fail(message)

    def _wait_idle(self, page: ScannerPage, timeout: float = 10.0):
        self._wait_until(
            lambda: not page._loading and not any(w.isRunning() for w in list(getattr(page, "_tx_workers", []))),
            timeout=timeout, message="Сканирование не завершилось за отведённое время",
        )
        QApplication.processEvents()

    def test_file_check_button_navigation_and_fallback(self):
        main = FakeMain(dict(config.DEFAULTS))
        page = ScannerPage(main)
        self.addCleanup(self._track_page(page))
        self.assertEqual(page.file_btn.text(), "Проверить файл…")
        self.assertTrue(page.file_btn.isEnabled())
        self.assertIn("Проверка файла", page.file_btn.toolTip())
        page.file_btn.click()
        self.assertEqual(main.navigated, ["filecheck"])

        no_nav = _NoNavMain(dict(config.DEFAULTS))
        page2 = ScannerPage(no_nav)
        self.addCleanup(self._track_page(page2))
        page2.file_btn.click()
        self.assertEqual(no_nav.toasts[-1], ("Раздел «Проверка файла» недоступен", "bad"))

    def test_file_check_button_disabled_while_scanning(self):
        main = FakeMain(dict(config.DEFAULTS))
        page = ScannerPage(main)
        self.addCleanup(self._track_page(page))
        state = {"limit": None}
        started = threading.Event()
        gate = threading.Event()
        self.addCleanup(gate.set)

        def fake_scan(mode="quick", zip_enabled=True, roots=None, progress=None, on_threat=None, cancel=None, **_kw):
            started.set()
            n = 0
            while not cancel.is_set() and not gate.is_set():
                if state["limit"] is not None and n >= state["limit"]:
                    break
                n += 1
                if progress is not None:
                    progress({
                        "phase": "scan", "mode": mode, "zip_enabled": zip_enabled,
                        "current": rf"C:\Temp\file{n}.exe", "files_scanned": n,
                        "archive_entries_scanned": 0, "archives_scanned": 0,
                        "threats_high": 0, "threats_medium": 0, "errors": 0, "elapsed": n * 0.1,
                    })
                time.sleep(0.002)
            cancelled = cancel.is_set()
            return {
                "mode": mode, "roots": list(roots or []), "zip_enabled": zip_enabled,
                "dirs_scanned": 1, "files_seen": n, "files_scanned": n, "errors": 0,
                "archives_scanned": 0, "archives_with_errors": 0, "archive_entries_scanned": 0,
                "threats_high": 0, "threats_medium": 0, "threats_total": 0,
                "duration": 0.01, "cancelled": cancelled, "threats": [],
            }

        with mock.patch.object(scanner_page_module.scanner, "scan", side_effect=fake_scan):
            page.start_scan("quick")
            self._wait_until(lambda: started.is_set() and page._loading)
            self.assertTrue(page.stop_btn.isEnabled())
            self.assertFalse(page.file_btn.isEnabled())
            self.assertFalse(page.quick_btn.isEnabled())
            self.assertFalse(page.full_btn.isEnabled())
            self.assertFalse(page.zip_chk.isEnabled())
            # A disabled button cannot navigate away even when clicked programmatically.
            page.file_btn.click()
            self.assertEqual(main.navigated, [])
            page._stop()
            self._wait_idle(page)
            self.assertTrue(page.last_result["cancelled"])
            self.assertTrue(page.file_btn.isEnabled())
            self.assertTrue(page.quick_btn.isEnabled())
            self.assertTrue(page.full_btn.isEnabled())
            self.assertTrue(page.zip_chk.isEnabled())
            self.assertFalse(page.stop_btn.isEnabled())
            self.assertEqual(page.stop_btn.text(), "Остановить")

            # After a normally completed scan the button is enabled again too.
            state["limit"] = 2
            started.clear()
            page.start_scan("quick")
            # The running UI state is applied synchronously by start_scan().
            self.assertTrue(page._loading)
            self.assertFalse(page.file_btn.isEnabled())
            self._wait_idle(page)
            self.assertFalse(page.last_result["cancelled"])
            self.assertEqual(page.last_result["files_scanned"], 2)
            self.assertTrue(page.file_btn.isEnabled())
            self.assertFalse(page.stop_btn.isEnabled())
            # It navigates normally after the scan finishes.
            page.file_btn.click()
            self.assertEqual(main.navigated, ["filecheck"])
