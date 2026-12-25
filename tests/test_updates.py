"""Tests for the GitHub Releases update check and the Settings «Обновления» card.

No real network requests are made: ``urllib.request.urlopen`` is replaced by in-memory
stand-ins in the core tests, and the background worker is mocked or uses a patched checker
in the UI tests.

Run:
    .venv\\Scripts\\python.exe -m unittest tests.test_updates -v
"""
from __future__ import annotations

import email.message
import io
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
_SESSION_DATA = tempfile.mkdtemp(prefix="totalityx_updates_tests_")
os.environ["TOTALITYX_DATA_DIR"] = _SESSION_DATA

from PySide6.QtGui import QPalette  # noqa: E402
from PySide6.QtWidgets import QApplication, QPushButton  # noqa: E402

from totalityx import __version__  # noqa: E402
from totalityx.core import config, paths, updates, winapi  # noqa: E402
from totalityx.ui.pages import base as base_module  # noqa: E402
from totalityx.ui.pages import settings_page as settings_page_module  # noqa: E402
from totalityx.ui.pages.settings_page import SettingsPage  # noqa: E402

_APP = QApplication.instance() or QApplication([])

RELEASE_URL = "https://github.com/tamerlangalimhanov6-arch/totalityX/releases/tag/v0.2.0"


def tearDownModule():
    import logging

    root = logging.getLogger("totalityx")
    for handler in list(root.handlers):
        handler.close()
        root.removeHandler(handler)
    shutil.rmtree(_SESSION_DATA, ignore_errors=True)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

class FakeResponse:
    def __init__(self, payload=None, raw: bytes | None = None):
        if raw is None:
            raw = json.dumps(payload).encode("utf-8") if payload is not None else b"{}"
        self._raw = raw
        self.read_arg = None

    def read(self, n=None):
        self.read_arg = n
        return self._raw if n is None else self._raw[:n]

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False


class FakeOpener:
    def __init__(self, response=None, error: Exception | None = None):
        self.response = response
        self.error = error
        self.calls: list[tuple] = []

    def __call__(self, request, timeout=None):
        self.calls.append((request, timeout))
        if self.error is not None:
            raise self.error
        return self.response


def release_payload(**overrides) -> dict:
    data = {
        "tag_name": "v0.2.0",
        "name": "totalityX 0.2.0",
        "body": "Новые возможности и исправления.",
        "html_url": RELEASE_URL,
        "draft": False,
        "prerelease": False,
    }
    data.update(overrides)
    return data


def http_error(code: int, remaining: str | None = None, url: str = updates.LATEST_RELEASE_API) -> urllib.error.HTTPError:
    headers = email.message.Message()
    if remaining is not None:
        headers["X-RateLimit-Remaining"] = remaining
    return urllib.error.HTTPError(url, code, "error", headers, io.BytesIO(b""))


# ---------------------------------------------------------------------------
# Version parsing and comparison
# ---------------------------------------------------------------------------

class VersionParsingTests(unittest.TestCase):
    def test_parse_version_accepts_common_forms(self):
        self.assertEqual(updates.parse_version("v0.2.1"), (0, 2, 1))
        self.assertEqual(updates.parse_version("0.2.1"), (0, 2, 1))
        self.assertEqual(updates.parse_version("  v1.2  "), (1, 2))
        self.assertEqual(updates.parse_version("v0.2.0-beta.1"), (0, 2, 0))
        self.assertEqual(updates.parse_version("1.0.0+build.5"), (1, 0, 0))
        self.assertEqual(updates.parse_version("2026.12.1"), (2026, 12, 1))
        self.assertEqual(updates.parse_version("V10.0"), (10, 0))

    def test_parse_version_rejects_bad_values(self):
        for bad in (None, "", "   ", "v", "abc", "v1..2", "1.2.-3", "1,2", "1.2 beta",
                    1, 0.2, True, ["1.2"], {"v": "1"}):
            self.assertIsNone(updates.parse_version(bad), repr(bad))

    def test_compare_versions_is_numeric(self):
        self.assertEqual(updates.compare_versions("v0.10.0", "0.9.9"), 1)
        self.assertEqual(updates.compare_versions("0.1.0", "0.1.0.0"), 0)
        self.assertEqual(updates.compare_versions("0.1.0", "0.1.1"), -1)
        self.assertEqual(updates.compare_versions("1.0.0-beta", "1.0.0"), 0)
        self.assertEqual(updates.compare_versions("v2", "1.99.99"), 1)
        self.assertEqual(updates.compare_versions("bogus", "0.0.0"), 0)

    def test_is_newer_requires_valid_versions(self):
        self.assertTrue(updates.is_newer("0.2.0", "0.1.0"))
        self.assertTrue(updates.is_newer("v1.0", "0.99.99"))
        self.assertFalse(updates.is_newer("0.1.0", "0.1.0"))
        self.assertFalse(updates.is_newer("0.1.0", "0.2.0"))
        self.assertFalse(updates.is_newer("bogus", "0.1.0"))
        self.assertFalse(updates.is_newer("0.2.0", "bogus"))
        self.assertFalse(updates.is_newer(None, None))

    def test_current_package_version_is_valid(self):
        self.assertEqual(updates.parse_version(__version__), (0, 1, 0))


# ---------------------------------------------------------------------------
# Core update check
# ---------------------------------------------------------------------------

class CheckForUpdateTests(unittest.TestCase):
    def test_newer_release_returns_update(self):
        response = FakeResponse(release_payload())
        opener = FakeOpener(response)
        result = updates.check_for_update(current="0.1.0", opener=opener, timeout=3.5)

        self.assertEqual(result["status"], "update")
        self.assertEqual(result["current"], "0.1.0")
        self.assertEqual(result["latest"], "0.2.0")
        self.assertEqual(result["tag"], "v0.2.0")
        self.assertEqual(result["url"], RELEASE_URL)
        self.assertEqual(result["name"], "totalityX 0.2.0")
        self.assertEqual(result["notes"], "Новые возможности и исправления.")
        self.assertEqual(result["error"], "")

        self.assertEqual(len(opener.calls), 1)
        request, timeout = opener.calls[0]
        self.assertEqual(timeout, 3.5)
        self.assertEqual(request.full_url, updates.LATEST_RELEASE_API)
        self.assertEqual(request.get_header("User-agent"), "totalityX/0.1.0")
        self.assertEqual(request.get_header("Accept"), "application/vnd.github+json")
        self.assertEqual(response.read_arg, updates.MAX_RESPONSE_BYTES)

    def test_defaults_use_package_version_and_timeout(self):
        opener = FakeOpener(FakeResponse(release_payload(tag_name=f"v{__version__}")))
        result = updates.check_for_update(opener=opener)
        self.assertEqual(result["status"], "current")
        self.assertEqual(result["current"], __version__)
        self.assertEqual(result["latest"], __version__)
        request, timeout = opener.calls[0]
        self.assertEqual(timeout, updates.REQUEST_TIMEOUT)
        self.assertEqual(request.get_header("User-agent"), f"totalityX/{__version__}")

    def test_same_or_older_release_returns_current(self):
        for tag, expected_latest in (("v0.1.0", "0.1.0"), ("v0.0.9", "0.0.9"), ("0.1", "0.1"),
                                     ("v0.1.0-beta.1", "0.1.0")):
            opener = FakeOpener(FakeResponse(release_payload(tag_name=tag)))
            result = updates.check_for_update(current="0.1.0", opener=opener)
            self.assertEqual(result["status"], "current", tag)
            self.assertEqual(result["latest"], expected_latest, tag)
            self.assertEqual(result["error"], "", tag)

    def test_release_notes_are_truncated(self):
        opener = FakeOpener(FakeResponse(release_payload(body="я" * (updates.MAX_NOTES_LEN + 500))))
        result = updates.check_for_update(current="0.1.0", opener=opener)
        self.assertEqual(len(result["notes"]), updates.MAX_NOTES_LEN)

    def test_non_github_release_url_falls_back_to_releases_page(self):
        for url in ("javascript:alert(1)", "https://evil.example/release", None, 42, ""):
            opener = FakeOpener(FakeResponse(release_payload(html_url=url)))
            result = updates.check_for_update(current="0.1.0", opener=opener)
            self.assertEqual(result["status"], "update", repr(url))
            self.assertEqual(result["url"], updates.RELEASES_PAGE_URL, repr(url))

    def test_non_string_name_and_body_are_ignored(self):
        opener = FakeOpener(FakeResponse(release_payload(name=None, body=["list"])))
        result = updates.check_for_update(current="0.1.0", opener=opener)
        self.assertEqual(result["status"], "update")
        self.assertEqual(result["name"], "")
        self.assertEqual(result["notes"], "")

    def test_draft_or_prerelease_is_reported_as_not_published(self):
        for flag in ("draft", "prerelease"):
            opener = FakeOpener(FakeResponse(release_payload(**{flag: True})))
            result = updates.check_for_update(current="0.1.0", opener=opener)
            self.assertEqual(result["status"], "error", flag)
            self.assertIn("не опубликован", result["error"])
            self.assertEqual(result["url"], updates.RELEASES_PAGE_URL)

    def test_invalid_tag_is_an_error(self):
        for tag in ("nightly", "", None, "v1..2"):
            opener = FakeOpener(FakeResponse(release_payload(tag_name=tag)))
            result = updates.check_for_update(current="0.1.0", opener=opener)
            self.assertEqual(result["status"], "error", repr(tag))
            self.assertIn("некорректной версией", result["error"])

    def test_malformed_json_is_an_error(self):
        opener = FakeOpener(FakeResponse(raw=b"<html>not json</html>"))
        result = updates.check_for_update(current="0.1.0", opener=opener)
        self.assertEqual(result["status"], "error")
        self.assertIn("некорректный ответ", result["error"])

        opener = FakeOpener(FakeResponse(payload=["v0.2.0"]))
        result = updates.check_for_update(current="0.1.0", opener=opener)
        self.assertEqual(result["status"], "error")
        self.assertIn("неожиданный формат", result["error"])

    def test_invalid_current_version_does_not_call_network(self):
        opener = FakeOpener(FakeResponse(release_payload()))
        result = updates.check_for_update(current="not-a-version", opener=opener)
        self.assertEqual(result["status"], "error")
        self.assertIn("установленную версию", result["error"])
        self.assertEqual(opener.calls, [])

    def test_http_errors_produce_russian_messages(self):
        cases = [
            (http_error(404), "релизы не найдены"),
            (http_error(403, remaining="0"), "превышен лимит запросов"),
            (http_error(429), "превышен лимит запросов"),
            (http_error(403, remaining="12"), "отклонил запрос"),
            (http_error(503), "временно недоступен (код 503)"),
            (http_error(418), "ошибку 418"),
        ]
        for error, expected in cases:
            opener = FakeOpener(error=error)
            result = updates.check_for_update(current="0.1.0", opener=opener)
            self.assertEqual(result["status"], "error", error.code)
            self.assertIn(expected, result["error"], error.code)
            self.assertEqual(result["url"], updates.RELEASES_PAGE_URL)

    def test_network_errors_produce_russian_messages(self):
        cases = [
            (urllib.error.URLError(TimeoutError("timed out")), "время ожидания"),
            (urllib.error.URLError(OSError("getaddrinfo failed")), "нет подключения к GitHub"),
            (TimeoutError("slow"), "время ожидания"),
            (RuntimeError("boom"), "ошибка запроса (RuntimeError)"),
        ]
        for error, expected in cases:
            opener = FakeOpener(error=error)
            result = updates.check_for_update(current="0.1.0", opener=opener)
            self.assertEqual(result["status"], "error", type(error).__name__)
            self.assertIn(expected, result["error"])
            self.assertEqual(result["current"], "0.1.0")
            self.assertEqual(result["latest"], "")
            self.assertEqual(result["url"], updates.RELEASES_PAGE_URL)

    def test_constants_point_to_the_project_repository(self):
        self.assertEqual(updates.GITHUB_REPO, "tamerlangalimhanov6-arch/totalityX")
        self.assertEqual(
            updates.LATEST_RELEASE_API,
            "https://api.github.com/repos/tamerlangalimhanov6-arch/totalityX/releases/latest",
        )
        self.assertEqual(updates.RELEASES_PAGE_URL, "https://github.com/tamerlangalimhanov6-arch/totalityX/releases")


# ---------------------------------------------------------------------------
# Settings page: «Обновления» card
# ---------------------------------------------------------------------------

class FakeMain:
    def __init__(self, cfg: dict):
        self.config = cfg
        self.applied: list[tuple] = []
        self.toasts: list[tuple[str, str]] = []

    def apply_config(self, restart_title: bool = False, initial: bool = False):
        self.applied.append((self.config.get("window_mode"), restart_title))

    def notify(self, text: str, tone: str = "ok"):
        self.toasts.append((text, tone))

    def relaunch_as_admin(self):
        pass


class SettingsUpdatesCardTests(unittest.TestCase):
    def setUp(self):
        self._old_env = os.environ.get("TOTALITYX_DATA_DIR")
        self.data_dir = tempfile.mkdtemp(prefix="totalityx_update_settings_")
        os.environ["TOTALITYX_DATA_DIR"] = self.data_dir
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        if self._old_env is None:
            os.environ.pop("TOTALITYX_DATA_DIR", None)
        else:
            os.environ["TOTALITYX_DATA_DIR"] = self._old_env
        shutil.rmtree(self.data_dir, ignore_errors=True)

    def _make_page(self, cfg: dict | None = None) -> tuple[FakeMain, SettingsPage]:
        old_style = _APP.styleSheet()
        old_palette = QPalette(_APP.palette())
        self.addCleanup(lambda: _APP.setStyleSheet(old_style))
        self.addCleanup(lambda: _APP.setPalette(old_palette))
        main = FakeMain(dict(config.DEFAULTS) if cfg is None else dict(cfg))
        page = SettingsPage(main)
        self.addCleanup(page.shutdown, 2000)
        self.addCleanup(lambda: page.deleteLater())
        return main, page

    @staticmethod
    def _pump_until(predicate, timeout: float = 4.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            QApplication.processEvents()
            if predicate():
                return True
            time.sleep(0.01)
        QApplication.processEvents()
        return bool(predicate())

    def test_card_controls_on_start(self):
        main, page = self._make_page()
        self.assertEqual(page.update_btn.text(), "Проверить обновления")
        self.assertEqual(page.update_btn.property("variant"), "primary")
        self.assertTrue(page.update_btn.isEnabled())
        self.assertEqual(page.update_open_btn.property("variant"), "link")
        self.assertTrue(page.update_open_btn.isHidden())
        self.assertEqual(page.update_releases_btn.text(), "Все релизы на GitHub")
        self.assertEqual(page.update_releases_btn.property("variant"), "link")
        self.assertEqual(page.update_status_label.objectName(), "dim")
        self.assertTrue(page.update_status_label.wordWrap())
        status = page.update_status_label.text()
        self.assertIn(f"Установлена версия {__version__}", status)
        self.assertIn("Проверить обновления", status)
        self.assertEqual(page._update_url, "")
        self.assertFalse(page._checking_updates)
        self.assertEqual(main.toasts, [])
        self.assertEqual(main.applied, [])

    def test_construction_and_on_show_do_not_call_network(self):
        with mock.patch.object(updates, "check_for_update") as checker:
            _main, page = self._make_page()
            page.on_show()
            self.assertEqual(checker.call_count, 0)

    def test_data_folder_button_has_clear_name_and_opens_data_dir(self):
        _main, page = self._make_page()
        buttons = {btn.text(): btn for btn in page.findChildren(QPushButton)}
        self.assertIn("Открыть папку с данными", buttons)
        self.assertNotIn("Открыть данные", buttons)
        self.assertIn("Открыть резервные копии", buttons)
        self.assertIn("Открыть правила", buttons)
        with mock.patch.object(settings_page_module.winapi, "open_folder") as open_folder:
            buttons["Открыть папку с данными"].click()
        open_folder.assert_called_once_with(paths.data_dir())

    def test_starting_check_runs_worker_and_disables_button(self):
        _main, page = self._make_page()
        calls = []

        def fake_run_task(owner, fn, on_done=None, on_error=None, on_finished=None, error_title="Ошибка"):
            calls.append({"owner": owner, "fn": fn, "on_done": on_done, "on_error": on_error,
                          "on_finished": on_finished})
            return object()

        with mock.patch.object(base_module, "run_task", side_effect=fake_run_task):
            page.update_btn.click()
            page._check_updates()  # repeated click while the check is running is ignored
            self.assertEqual(len(calls), 1)
            self.assertIs(calls[0]["owner"], page)
            self.assertIs(calls[0]["fn"], updates.check_for_update)
            self.assertFalse(page.update_btn.isEnabled())
            self.assertTrue(page.update_open_btn.isHidden())
            self.assertEqual(page.update_status_label.text(), "Проверка обновлений на GitHub…")
            self.assertTrue(page._checking_updates)

            calls[0]["on_done"]({
                "status": "current", "current": "0.1.0", "latest": "0.1.0", "tag": "v0.1.0",
                "url": updates.RELEASES_PAGE_URL, "name": "", "notes": "", "error": "",
            })
            calls[0]["on_finished"]()
        self.assertTrue(page.update_btn.isEnabled())
        self.assertFalse(page._checking_updates)
        self.assertIn("последняя версия", page.update_status_label.text())

    def test_update_result_shows_version_and_opens_release_page(self):
        _main, page = self._make_page()
        page.update_btn.setEnabled(False)
        page._checking_updates = True
        page._apply_update_result({
            "status": "update", "current": "0.1.0", "latest": "0.2.0", "tag": "v0.2.0",
            "url": RELEASE_URL, "name": "totalityX 0.2.0", "notes": "…", "error": "",
        })
        self.assertTrue(page.update_btn.isEnabled())
        self.assertFalse(page._checking_updates)
        status = page.update_status_label.text()
        self.assertIn("Доступна новая версия 0.2.0", status)
        self.assertIn("установлена 0.1.0", status)
        self.assertIn("вручную", status)
        self.assertIn("автоматическая установка не выполняется", status)
        self.assertFalse(page.update_open_btn.isHidden())
        self.assertEqual(page.update_open_btn.text(), "Открыть релиз 0.2.0")
        self.assertEqual(page._update_url, RELEASE_URL)

        with mock.patch.object(settings_page_module.winapi, "open_url", return_value=True) as open_url:
            page.update_open_btn.click()
            page.update_releases_btn.click()
        self.assertEqual(open_url.call_args_list, [mock.call(RELEASE_URL), mock.call(updates.RELEASES_PAGE_URL)])

    def test_current_result_hides_release_button(self):
        _main, page = self._make_page()
        page._apply_update_result({
            "status": "update", "current": "0.1.0", "latest": "0.2.0", "tag": "v0.2.0",
            "url": RELEASE_URL, "error": "",
        })
        self.assertFalse(page.update_open_btn.isHidden())
        page._apply_update_result({
            "status": "current", "current": "0.2.0", "latest": "0.2.0", "tag": "v0.2.0",
            "url": RELEASE_URL, "error": "",
        })
        self.assertTrue(page.update_open_btn.isHidden())
        self.assertEqual(page._update_url, "")
        self.assertIn("последняя версия totalityX (0.2.0)", page.update_status_label.text())
        self.assertTrue(page.update_btn.isEnabled())

    def test_error_result_and_worker_error_reenable_button(self):
        _main, page = self._make_page()
        page._checking_updates = True
        page._apply_update_result({
            "status": "error", "current": "0.1.0", "latest": "", "tag": "", "url": "",
            "name": "", "notes": "", "error": "нет подключения к GitHub.",
        })
        self.assertIn("Не удалось проверить обновления: нет подключения к GitHub.", page.update_status_label.text())
        self.assertTrue(page.update_open_btn.isHidden())
        self.assertTrue(page.update_btn.isEnabled())
        self.assertFalse(page._checking_updates)

        page._checking_updates = True
        page.update_btn.setEnabled(False)
        page._on_update_error("boom")
        self.assertIn("boom", page.update_status_label.text())
        self.assertTrue(page.update_btn.isEnabled())
        self.assertFalse(page._checking_updates)

        page._apply_update_result("unexpected")
        self.assertIn("неожиданный формат ответа", page.update_status_label.text())
        self.assertTrue(page.update_btn.isEnabled())

    def test_release_button_falls_back_to_releases_page(self):
        _main, page = self._make_page()
        with mock.patch.object(settings_page_module.winapi, "open_url", return_value=True) as open_url:
            page._open_update_release()
        open_url.assert_called_once_with(updates.RELEASES_PAGE_URL)

    def test_open_url_failure_shows_toast(self):
        main, page = self._make_page()
        with mock.patch.object(settings_page_module.winapi, "open_url", return_value=False):
            page.update_releases_btn.click()
        self.assertEqual(main.toasts[-1], ("Не удалось открыть ссылку в браузере", "bad"))

    def test_real_worker_delivers_result_to_ui(self):
        _main, page = self._make_page()
        result = {
            "status": "update", "current": "0.1.0", "latest": "0.3.0", "tag": "v0.3.0",
            "url": "https://github.com/tamerlangalimhanov6-arch/totalityX/releases/tag/v0.3.0",
            "name": "totalityX 0.3.0", "notes": "", "error": "",
        }
        with mock.patch.object(updates, "check_for_update", return_value=result) as checker:
            page.update_btn.click()
            self.assertFalse(page.update_btn.isEnabled())
            self.assertTrue(
                self._pump_until(lambda: page.update_btn.isEnabled()),
                "фоновый поток проверки обновлений не завершился",
            )
        checker.assert_called_once_with()
        self.assertIn("Доступна новая версия 0.3.0", page.update_status_label.text())
        self.assertFalse(page.update_open_btn.isHidden())
        self.assertEqual(list(getattr(page, "_tx_workers", [])), [])


if __name__ == "__main__":
    unittest.main()
