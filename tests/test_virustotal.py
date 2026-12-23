"""Tests for the VirusTotal API v3 client, the API key setting and the Settings page card.

No real network requests are made: the network layer (``virustotal._open`` and
``http.client.HTTPSConnection``) is replaced with in-memory stand-ins.

Run:
    .venv\\Scripts\\python.exe -m unittest tests.test_virustotal -v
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
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
_SESSION_DATA = tempfile.mkdtemp(prefix="totalityx_vt_tests_")
os.environ["TOTALITYX_DATA_DIR"] = _SESSION_DATA

from PySide6.QtGui import QPalette  # noqa: E402
from PySide6.QtWidgets import QApplication, QLineEdit  # noqa: E402

from totalityx.core import config, paths, virustotal, winapi  # noqa: E402
from totalityx.ui.pages import settings_page as settings_page_module  # noqa: E402
from totalityx.ui.pages.settings_page import SettingsPage  # noqa: E402

_APP = QApplication.instance() or QApplication([])

KEY = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2"
SHA = hashlib.sha256(b"sample payload").hexdigest()
OTHER_SHA = "b" * 64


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
    def __init__(self, payload=None, status: int = 200, raw: bytes | None = None):
        if raw is None:
            raw = json.dumps(payload).encode("utf-8") if payload is not None else b"{}"
        self.status = status
        self._raw = raw

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _http_error(code: int, body: bytes = b"", headers: dict | None = None) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        "https://www.virustotal.com/api/v3/files/" + SHA, code, "error", headers or {}, io.BytesIO(body)
    )


def _header(request, name: str) -> str | None:
    for key, value in request.header_items():
        if key.lower() == name.lower():
            return value
    return None


def _results() -> dict:
    return {
        "EngineB": {"category": "malicious", "result": "Trojan.B", "engine_name": "EngineB",
                     "engine_version": "2.0", "engine_update": "20261222", "method": "blacklist"},
        "EngineA": {"category": "malicious", "result": "Trojan.A", "engine_name": "EngineA",
                     "engine_version": "1.0", "engine_update": "20261221", "method": "blacklist"},
        "EngineC": {"category": "suspicious", "result": "Suspicious.C", "engine_name": "EngineC"},
        "EngineD": {"category": "harmless", "result": None, "engine_name": "EngineD"},
        "EngineE": {"category": "undetected", "result": None, "engine_name": "EngineE"},
        "EngineF": {"category": "malicious", "result": None, "engine_name": "EngineF"},
        "Broken": "not a dict",
    }


def _stats() -> dict:
    return {"harmless": 2, "malicious": 2, "suspicious": 1, "undetected": 0, "timeout": 0,
            "confirmed-timeout": 0, "failure": 0, "type-unsupported": 0}


def _file_payload(sha: str = SHA, **overrides) -> dict:
    attrs = {
        "last_analysis_stats": _stats(),
        "last_analysis_results": _results(),
        "names": ["sample.bin", 123, "other.bin"],
        "meaningful_name": "sample.bin",
        "type_description": "Win32 EXE",
        "size": 12345,
        "times_submitted": 17,
        "reputation": -12,
        "total_votes": {"harmless": 3, "malicious": 5},
        "tags": ["pe", "signed", 42],
        "popular_threat_classification": {"suggested_threat_label": "trojan.generic"},
        "signature_info": {"verified": "Signed", "signers": "Test Co", "count": 2, "poor": None},
        "first_submission_date": 1700000000,
        "last_submission_date": 1700003600,
        "last_analysis_date": 1700007200,
        "last_modification_date": 1700010800,
    }
    attrs.update(overrides)
    return {"id": sha, "type": "file", "attributes": attrs}


def _upload_ok(analysis_id: str = "analysis_123") -> dict:
    return {"data": {"type": "analysis", "id": analysis_id}}


class _FakeConn:
    """In-memory stand-in for http.client.HTTPSConnection used by large uploads."""

    instances: list["_FakeConn"] = []
    status = 200
    raw = b"{}"
    send_error: Exception | None = None
    on_send = None

    def __init__(self, host, port=None, timeout=None, context=None):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.context = context
        self.method = ""
        self.target = ""
        self.headers: list[tuple[str, str]] = []
        self.sent: list[bytes] = []
        self.closed = False
        self.response_reads = 0
        type(self).instances.append(self)

    def putrequest(self, method, target):
        self.method = method
        self.target = target

    def putheader(self, key, value):
        self.headers.append((key, value))

    def endheaders(self):
        pass

    def send(self, data):
        if type(self).send_error is not None:
            raise type(self).send_error
        self.sent.append(bytes(data))
        if type(self).on_send is not None:
            type(self).on_send(self, data)

    def getresponse(self):
        conn = self

        class _Resp:
            status = type(conn).status

            def read(self_inner):
                conn.response_reads += 1
                return type(conn).raw

        return _Resp()

    def close(self):
        self.closed = True

    def body(self) -> bytes:
        return b"".join(self.sent)

    def header(self, name: str) -> str | None:
        for key, value in self.headers:
            if key.lower() == name.lower():
                return value
        return None


# ---------------------------------------------------------------------------
# Key / hash helpers
# ---------------------------------------------------------------------------

class KeyHelperTests(unittest.TestCase):
    def test_normalize_api_key_accepts_valid_keys(self):
        self.assertEqual(virustotal.normalize_api_key(KEY), KEY)
        self.assertEqual(virustotal.normalize_api_key("  " + KEY + "\n"), KEY)
        self.assertEqual(virustotal.normalize_api_key(f'"{KEY}"'), KEY)
        self.assertEqual(virustotal.normalize_api_key("'" + KEY + "'"), KEY)
        self.assertEqual(virustotal.normalize_api_key("abcd_efgh-ijkl_mnop"), "abcd_efgh-ijkl_mnop")
        self.assertEqual(virustotal.normalize_api_key("a" * 16), "a" * 16)
        self.assertEqual(virustotal.normalize_api_key("a" * 128), "a" * 128)
        # Internal whitespace is dropped, matching how keys are copied from the site.
        self.assertEqual(virustotal.normalize_api_key("abcd efgh ijkl mnop"), "abcdefghijklmnop")

    def test_normalize_api_key_rejects_unusable_values(self):
        for value in (
            None, 123, 12.5, True, b"a" * 64, [], {},
            "", "   ", "short", "a" * 15, "a" * 129,
            "ключ-из-кириллицы-12345", "abcd!efgh@ijkl#mnop", "abcd/efgh+ijkl=mnop",
            "abcd\tefgh\nijkl", "a" * 63 + "!",
        ):
            with self.subTest(value=value):
                self.assertEqual(virustotal.normalize_api_key(value), "")

    def test_mask_api_key(self):
        self.assertEqual(virustotal.mask_api_key(KEY), "…a1b2")
        self.assertEqual(virustotal.mask_api_key("abcdefghijklmnop"), "…mnop")
        self.assertEqual(virustotal.mask_api_key("invalid"), "")
        self.assertEqual(virustotal.mask_api_key(None), "")

    def test_valid_sha256(self):
        self.assertTrue(virustotal.valid_sha256(SHA))
        self.assertTrue(virustotal.valid_sha256("0" * 64))
        for value in (SHA.upper(), SHA[:63], SHA + "0", "", None, 123, "g" * 64):
            with self.subTest(value=value):
                self.assertFalse(virustotal.valid_sha256(value))

    def test_error_objects(self):
        exc = virustotal.VirusTotalError("сообщение", "auth", 401)
        self.assertEqual(exc.message, "сообщение")
        self.assertEqual(exc.kind, "auth")
        self.assertEqual(exc.status, 401)
        self.assertEqual(str(exc), "сообщение")
        cancelled = virustotal.VirusTotalCancelled()
        self.assertIsInstance(cancelled, virustotal.VirusTotalError)
        self.assertEqual(cancelled.kind, "cancelled")


# ---------------------------------------------------------------------------
# Low-level HTTP layer
# ---------------------------------------------------------------------------

class RequestLayerTests(unittest.TestCase):
    def test_successful_request_sets_headers_and_returns_json(self):
        seen = []

        def fake_open(request, timeout):
            seen.append((request, timeout))
            return FakeResponse({"data": {"ok": True}})

        with mock.patch.object(virustotal, "_open", side_effect=fake_open):
            result = virustotal._request("GET", "https://www.virustotal.com/api/v3/files/" + SHA, KEY, timeout=7.5)
        self.assertEqual(result, {"data": {"ok": True}})
        self.assertEqual(len(seen), 1)
        request, timeout = seen[0]
        self.assertEqual(request.full_url, "https://www.virustotal.com/api/v3/files/" + SHA)
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(timeout, 7.5)
        self.assertEqual(_header(request, "x-apikey"), KEY)
        self.assertEqual(_header(request, "accept"), "application/json")
        self.assertEqual(_header(request, "user-agent"), "totalityX")

    def test_custom_headers_are_merged(self):
        seen = []

        def fake_open(request, _timeout):
            seen.append(request)
            return FakeResponse({"ok": 1})

        with mock.patch.object(virustotal, "_open", side_effect=fake_open):
            virustotal._request("POST", "https://www.virustotal.com/api/v3/files", KEY, data=b"abc",
                                headers={"Content-Type": "multipart/form-data; boundary=xyz", "Content-Length": "3"})
        request = seen[0]
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.data, b"abc")
        self.assertEqual(_header(request, "content-type"), "multipart/form-data; boundary=xyz")
        self.assertEqual(_header(request, "content-length"), "3")
        self.assertEqual(_header(request, "x-apikey"), KEY)

    def test_http_errors_are_mapped_to_russian_messages(self):
        cases = [
            (401, b"", None, "auth", "Неверный ключ API VirusTotal", ("401", "Настройки")),
            (403, b"", None, "auth", "Доступ к VirusTotal запрещён", ("403",)),
            (404, b"", None, "not_found", "Файл не найден в базе VirusTotal", ("базе VirusTotal",)),
            (429, b"", None, "rate_limit", "Превышен лимит запросов VirusTotal", ("429", "4 запроса в минуту", "500 в день")),
            (413, b"", None, "too_large", "Файл слишком большой", ("413",)),
            (500, b"", None, "server", "Сервер VirusTotal временно недоступен", ("HTTP 500",)),
            (503, b"", None, "server", "Сервер VirusTotal временно недоступен", ("HTTP 503",)),
            (418, b'{"error": {"message": "I am a teapot"}}', None, "bad_request", "VirusTotal отклонил запрос",
             ("HTTP 418", "I am a teapot")),
            (400, b"not json", None, "bad_request", "VirusTotal отклонил запрос", ("HTTP 400",)),
        ]
        for status, body, headers, kind, part, must in cases:
            with self.subTest(status=status):
                with mock.patch.object(virustotal, "_open", side_effect=_http_error(status, body, headers)):
                    with self.assertRaises(virustotal.VirusTotalError) as ctx:
                        virustotal._request("GET", "https://www.virustotal.com/api/v3/files/x", KEY)
                err = ctx.exception
                self.assertEqual(err.kind, kind)
                self.assertEqual(err.status, status)
                self.assertIn(part, err.message)
                for text in must:
                    self.assertIn(text, err.message)
                self.assertNotIn(KEY, err.message)
                if status == 400:
                    self.assertNotIn("not json", err.message)
                if status != 429:
                    self.assertNotIn("Повторите попытку через", err.message)

    def test_rate_limit_includes_retry_after_seconds(self):
        with mock.patch.object(virustotal, "_open", side_effect=_http_error(429, b"", {"Retry-After": "42"})):
            with self.assertRaises(virustotal.VirusTotalError) as ctx:
                virustotal._request("GET", "https://www.virustotal.com/api/v3/files/x", KEY)
        self.assertEqual(ctx.exception.kind, "rate_limit")
        self.assertIn("Повторите попытку через 42 с.", ctx.exception.message)
        # A non-numeric Retry-After header is ignored.
        with mock.patch.object(virustotal, "_open", side_effect=_http_error(429, b"", {"Retry-After": "soon"})):
            with self.assertRaises(virustotal.VirusTotalError) as ctx:
                virustotal._request("GET", "https://www.virustotal.com/api/v3/files/x", KEY)
        self.assertNotIn("Повторите попытку", ctx.exception.message)

    def test_network_and_ssl_errors(self):
        cases = [
            (urllib.error.URLError("connection refused"), "Не удалось подключиться к VirusTotal", "connection refused"),
            (TimeoutError("timed out"), "Не удалось подключиться к VirusTotal", "timed out"),
            (ConnectionResetError("reset by peer"), "Не удалось подключиться к VirusTotal", "reset by peer"),
            (urllib.error.URLError(virustotal.ssl.SSLError("certificate verify failed")),
             "Ошибка защищённого соединения с VirusTotal", "certificate verify failed"),
        ]
        for exc, part, detail in cases:
            with self.subTest(exc=repr(exc)):
                with mock.patch.object(virustotal, "_open", side_effect=exc):
                    with self.assertRaises(virustotal.VirusTotalError) as ctx:
                        virustotal._request("GET", "https://www.virustotal.com/api/v3/files/x", KEY)
                self.assertEqual(ctx.exception.kind, "network")
                self.assertIn(part, ctx.exception.message)
                self.assertIn(detail, ctx.exception.message)

    def test_invalid_json_and_unexpected_json_shapes(self):
        with mock.patch.object(virustotal, "_open", return_value=FakeResponse(raw=b"<html>oops</html>")):
            with self.assertRaises(virustotal.VirusTotalError) as ctx:
                virustotal._request("GET", "https://www.virustotal.com/api/v3/files/x", KEY)
        self.assertEqual(ctx.exception.kind, "bad_response")
        self.assertIn("не JSON", ctx.exception.message)
        with mock.patch.object(virustotal, "_open", return_value=FakeResponse(payload=[1, 2, 3])):
            with self.assertRaises(virustotal.VirusTotalError) as ctx:
                virustotal._request("GET", "https://www.virustotal.com/api/v3/files/x", KEY)
        self.assertEqual(ctx.exception.kind, "bad_response")
        self.assertIn("неожиданный формат", ctx.exception.message)

    def test_cancel_before_request_skips_network(self):
        cancel = threading.Event()
        cancel.set()
        with mock.patch.object(virustotal, "_open") as fake_open:
            with self.assertRaises(virustotal.VirusTotalCancelled):
                virustotal._request("GET", "https://www.virustotal.com/api/v3/files/x", KEY, cancel=cancel)
        fake_open.assert_not_called()

    def test_invalid_url_becomes_bad_request(self):
        with mock.patch.object(virustotal, "_open") as fake_open:
            with self.assertRaises(virustotal.VirusTotalError) as ctx:
                virustotal._request("GET", "http://[::bad", KEY)
        self.assertEqual(ctx.exception.kind, "bad_request")
        self.assertIn("Некорректный запрос к VirusTotal", ctx.exception.message)
        fake_open.assert_not_called()


# ---------------------------------------------------------------------------
# Report normalization
# ---------------------------------------------------------------------------

class ReportNormalizationTests(unittest.TestCase):
    def test_full_file_payload(self):
        report = virustotal.normalize_file_report(_file_payload())
        self.assertTrue(report["found"])
        self.assertEqual(report["source"], "lookup")
        self.assertEqual(report["sha256"], SHA)
        self.assertEqual(report["stats"], {**_stats(), "type-unsupported": 0})
        self.assertEqual(report["engines_total"], 7)  # number of entries in last_analysis_results
        self.assertEqual(report["names"], ["sample.bin", "other.bin"])
        self.assertEqual(report["meaningful_name"], "sample.bin")
        self.assertEqual(report["type_description"], "Win32 EXE")
        self.assertEqual(report["size"], 12345)
        self.assertEqual(report["times_submitted"], 17)
        self.assertEqual(report["reputation"], -12)
        self.assertEqual(report["votes"], {"harmless": 3, "malicious": 5})
        self.assertEqual(report["tags"], ["pe", "signed"])
        self.assertEqual(report["threat_label"], "trojan.generic")
        self.assertEqual(report["signature_info"], {"verified": "Signed", "signers": "Test Co", "count": "2"})
        self.assertEqual(report["first_submission_date"], "2023-11-14 22:13:20 UTC")
        self.assertEqual(report["last_submission_date"], "2023-11-14 23:13:20 UTC")
        self.assertEqual(report["last_analysis_date"], "2023-11-15 00:13:20 UTC")
        self.assertEqual(report["last_modification_date"], "2023-11-15 01:13:20 UTC")
        self.assertEqual(report["gui_url"], f"https://www.virustotal.com/gui/file/{SHA}")
        detections = report["detections"]
        self.assertEqual([d["engine"] for d in detections], ["EngineA", "EngineB", "EngineC"])
        self.assertEqual(detections[0]["category"], "malicious")
        self.assertEqual(detections[0]["result"], "Trojan.A")
        self.assertEqual(detections[0]["version"], "1.0")
        self.assertEqual(detections[0]["update"], "20261221")
        self.assertEqual(detections[0]["method"], "blacklist")
        self.assertEqual(detections[1]["result"], "Trojan.B")
        self.assertEqual(detections[2]["category"], "suspicious")
        self.assertEqual(detections[2]["result"], "Suspicious.C")

    def test_empty_and_malformed_payload_defaults(self):
        report = virustotal.normalize_file_report({})
        self.assertEqual(report["sha256"], "0" * 64)
        self.assertEqual(report["stats"], {key: 0 for key in virustotal._STAT_KEYS})
        self.assertEqual(report["engines_total"], 0)
        self.assertEqual(report["detections"], [])
        self.assertEqual(report["names"], [])
        self.assertEqual(report["votes"], {"harmless": 0, "malicious": 0})
        self.assertEqual(report["tags"], [])
        self.assertEqual(report["signature_info"], {})
        self.assertEqual(report["first_submission_date"], "")
        self.assertEqual(report["gui_url"], "https://www.virustotal.com/gui/file/" + "0" * 64)
        malformed = {
            "id": OTHER_SHA.lower(),
            "attributes": {
                "last_analysis_stats": {"harmless": True, "malicious": "5", "undetected": 3, "suspicious": 1.9},
                "last_analysis_results": "oops",
                "total_votes": [], "names": "not a list", "tags": [None, 5, "tag"],
                "signature_info": {"a": True, "b": None, "c": {"nested": 1}},
                "size": True, "times_submitted": "many", "reputation": False,
                "popular_threat_classification": "x",
                "first_submission_date": 0,
            },
        }
        report = virustotal.normalize_file_report(malformed)
        self.assertEqual(report["stats"]["harmless"], 0)   # booleans are not counts
        self.assertEqual(report["stats"]["malicious"], 0)
        self.assertEqual(report["stats"]["undetected"], 3)
        self.assertEqual(report["stats"]["suspicious"], 1)
        self.assertEqual(report["engines_total"], 4)       # fallback: sum of sanitized stats (3 + 1)
        self.assertIsNone(report["size"])
        self.assertIsNone(report["times_submitted"])
        self.assertIsNone(report["reputation"])
        self.assertEqual(report["tags"], ["tag"])
        self.assertEqual(report["signature_info"], {})
        self.assertEqual(report["first_submission_date"], "")

    def test_timestamp_helper(self):
        self.assertEqual(virustotal._ts(0), "")
        self.assertEqual(virustotal._ts(-5), "")
        self.assertEqual(virustotal._ts("1700000000"), "")
        self.assertEqual(virustotal._ts(10 ** 20), "")
        self.assertEqual(virustotal._ts(1700000000), "2023-11-14 22:13:20 UTC")


# ---------------------------------------------------------------------------
# lookup_file
# ---------------------------------------------------------------------------

class LookupTests(unittest.TestCase):
    def test_lookup_success_sends_only_hash(self):
        seen = []

        def fake_open(request, timeout):
            seen.append(request)
            return FakeResponse({"data": _file_payload(OTHER_SHA)})

        with mock.patch.object(virustotal, "_open", side_effect=fake_open):
            report = virustotal.lookup_file(KEY, OTHER_SHA.upper())
        self.assertEqual(len(seen), 1)
        request = seen[0]
        self.assertEqual(request.full_url, f"https://www.virustotal.com/api/v3/files/{OTHER_SHA}")
        self.assertEqual(request.get_method(), "GET")
        self.assertIsNone(request.data)  # only the hash travels in the URL, never file content
        self.assertEqual(_header(request, "x-apikey"), KEY)
        self.assertEqual(report["sha256"], OTHER_SHA)
        self.assertEqual(report["source"], "lookup")
        self.assertEqual(report["engines_total"], 7)
        self.assertEqual(len(report["detections"]), 3)

    def test_lookup_not_found_returns_none(self):
        with mock.patch.object(virustotal, "_open", side_effect=_http_error(404)):
            self.assertIsNone(virustotal.lookup_file(KEY, SHA))

    def test_lookup_propagates_other_errors(self):
        with mock.patch.object(virustotal, "_open", side_effect=_http_error(401)):
            with self.assertRaises(virustotal.VirusTotalError) as ctx:
                virustotal.lookup_file(KEY, SHA)
        self.assertEqual(ctx.exception.kind, "auth")
        self.assertEqual(ctx.exception.status, 401)

    def test_lookup_validates_key_and_hash_before_network(self):
        with mock.patch.object(virustotal, "_open") as fake_open:
            for bad_key in ("", "   ", None, "short", "bad!key"):
                with self.subTest(bad_key=bad_key):
                    with self.assertRaises(virustotal.VirusTotalError) as ctx:
                        virustotal.lookup_file(bad_key, SHA)
                    self.assertEqual(ctx.exception.kind, "auth")
                    self.assertIn("Ключ API VirusTotal не задан", ctx.exception.message)
            for bad_hash in ("", "abc", None, SHA.upper() + "x", "z" * 64):
                with self.subTest(bad_hash=bad_hash):
                    with self.assertRaises(virustotal.VirusTotalError) as ctx:
                        virustotal.lookup_file(KEY, bad_hash)
                    self.assertEqual(ctx.exception.kind, "bad_request")
                    self.assertIn("Некорректный SHA-256", ctx.exception.message)
        fake_open.assert_not_called()

    def test_lookup_bad_payload(self):
        with mock.patch.object(virustotal, "_open", return_value=FakeResponse({"data": "nope"})):
            with self.assertRaises(virustotal.VirusTotalError) as ctx:
                virustotal.lookup_file(KEY, SHA)
        self.assertEqual(ctx.exception.kind, "bad_response")


# ---------------------------------------------------------------------------
# upload_file (direct multipart and large streamed upload)
# ---------------------------------------------------------------------------

class UploadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="totalityx_vt_upload_")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _file(self, name: str, data: bytes) -> str:
        path = os.path.join(self.tmp, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def test_direct_upload_builds_multipart_and_reports_progress(self):
        payload = b"hello upload payload"
        path = self._file("sample.bin", payload)
        seen = []

        def fake_open(request, timeout):
            seen.append((request, timeout))
            return FakeResponse(_upload_ok("analysis_123"))

        progress: list[tuple[int, int]] = []
        with mock.patch.object(virustotal, "_open", side_effect=fake_open):
            result = virustotal.upload_file(KEY, path, progress=lambda sent, total: progress.append((sent, total)))
        self.assertEqual(result, {"analysis_id": "analysis_123", "file_id": "", "size": len(payload)})
        self.assertEqual(progress, [(len(payload), len(payload))])
        request, timeout = seen[0]
        self.assertEqual(request.full_url, "https://www.virustotal.com/api/v3/files")
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(timeout, virustotal.REQUEST_TIMEOUT)
        self.assertEqual(_header(request, "x-apikey"), KEY)
        content_type = _header(request, "content-type")
        self.assertTrue(content_type.startswith("multipart/form-data; boundary=----totalityX"))
        boundary = content_type.split("boundary=", 1)[1]
        self.assertEqual(_header(request, "content-length"), str(len(request.data)))
        body = request.data
        self.assertIn(f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="sample.bin"'.encode(), body)
        self.assertIn(b"Content-Type: application/octet-stream\r\n\r\n" + payload + b"\r\n", body)
        self.assertTrue(body.endswith(f"--{boundary}--\r\n".encode()))

    def test_upload_filename_override_is_sanitized(self):
        path = self._file("real.bin", b"data")
        seen = []

        def fake_open(request, _timeout):
            seen.append(request)
            return FakeResponse(_upload_ok())

        with mock.patch.object(virustotal, "_open", side_effect=fake_open):
            virustotal.upload_file(KEY, path, filename='weird"name\r\n.bin')
        body = seen[0].data
        self.assertIn(b'filename="weird_name__.bin"', body)
        self.assertNotIn(b'filename="real.bin"', body)

    def test_upload_response_variants(self):
        path = self._file("sample.bin", b"data")
        with mock.patch.object(virustotal, "_open", return_value=FakeResponse(
                {"data": {"type": "file", "id": "file_id_1"}})):
            result = virustotal.upload_file(KEY, path)
        self.assertEqual(result, {"analysis_id": "", "file_id": "file_id_1", "size": 4})
        for bad in ({"data": {"type": "analysis", "id": ""}}, {"data": {"type": "unknown", "id": "x"}},
                    {"data": {}}, {"data": "string"}, {}):
            with self.subTest(bad=bad):
                with mock.patch.object(virustotal, "_open", return_value=FakeResponse(bad)):
                    with self.assertRaises(virustotal.VirusTotalError) as ctx:
                        virustotal.upload_file(KEY, path)
                self.assertEqual(ctx.exception.kind, "bad_response")

    def test_upload_validation_and_cancel(self):
        with mock.patch.object(virustotal, "_open") as fake_open:
            with self.assertRaises(virustotal.VirusTotalError) as ctx:
                virustotal.upload_file("", self._file("x.bin", b"x"))
            self.assertEqual(ctx.exception.kind, "auth")
            path = os.path.join(self.tmp, "missing.bin")
            with self.assertRaises(virustotal.VirusTotalError) as ctx:
                virustotal.upload_file(KEY, path)
            self.assertEqual(ctx.exception.kind, "file")
            self.assertIn("Не удалось прочитать файл для отправки", ctx.exception.message)
            cancel = threading.Event()
            cancel.set()
            with self.assertRaises(virustotal.VirusTotalCancelled):
                virustotal.upload_file(KEY, self._file("y.bin", b"y"), cancel=cancel)
        fake_open.assert_not_called()

    def test_upload_oversized_file_is_rejected_before_reading(self):
        path = self._file("big.bin", b"1234")
        with mock.patch.object(virustotal.os.path, "getsize", return_value=virustotal.MAX_UPLOAD_BYTES + 1), \
                mock.patch.object(virustotal, "_open") as fake_open:
            with self.assertRaises(virustotal.VirusTotalError) as ctx:
                virustotal.upload_file(KEY, path)
        self.assertEqual(ctx.exception.kind, "too_large")
        self.assertIn("650 МБ", ctx.exception.message)
        fake_open.assert_not_called()

    def test_upload_read_error_and_broken_progress_callback(self):
        path = self._file("sample.bin", b"data")
        with mock.patch.object(virustotal, "_open") as fake_open, \
                mock.patch("builtins.open", side_effect=PermissionError("denied")):
            with self.assertRaises(virustotal.VirusTotalError) as ctx:
                virustotal.upload_file(KEY, path)
        self.assertEqual(ctx.exception.kind, "file")
        self.assertIn("denied", ctx.exception.message)
        fake_open.assert_not_called()

        def broken_progress(_sent, _total):
            raise RuntimeError("ui is gone")

        with mock.patch.object(virustotal, "_open", return_value=FakeResponse(_upload_ok("a1"))):
            result = virustotal.upload_file(KEY, path, progress=broken_progress)
        self.assertEqual(result["analysis_id"], "a1")

    def test_multipart_parts_handle_empty_filename(self):
        prefix, suffix = virustotal._multipart_parts({"extra": "1"}, "", "BOUND")
        self.assertIn(b'name="extra"\r\n\r\n1\r\n', prefix)
        self.assertIn(b'filename="file.bin"', prefix)
        self.assertEqual(suffix, b"\r\n--BOUND--\r\n")


class UploadUrlTests(unittest.TestCase):
    def test_get_upload_url(self):
        seen = []

        def fake_open(request, _timeout):
            seen.append(request)
            return FakeResponse({"data": "https://upload.virustotal.example/v3/files"})

        with mock.patch.object(virustotal, "_open", side_effect=fake_open):
            url = virustotal.get_upload_url(KEY)
        self.assertEqual(url, "https://upload.virustotal.example/v3/files")
        self.assertEqual(seen[0].full_url, "https://www.virustotal.com/api/v3/files/upload_url")
        self.assertEqual(seen[0].get_method(), "GET")

    def test_get_upload_url_rejects_bad_values(self):
        for response in ({"data": "http://upload.example/files"}, {"data": ""}, {"data": None},
                         {"data": 123}, {"data": "ftp://upload.example/files"}):
            with self.subTest(response=response):
                with mock.patch.object(virustotal, "_open", return_value=FakeResponse(response)):
                    with self.assertRaises(virustotal.VirusTotalError) as ctx:
                        virustotal.get_upload_url(KEY)
                self.assertEqual(ctx.exception.kind, "bad_response")
                self.assertIn("некорректный адрес для загрузки", ctx.exception.message)


class StreamUploadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="totalityx_vt_stream_")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        _FakeConn.instances = []
        _FakeConn.status = 200
        _FakeConn.raw = json.dumps(_upload_ok("big_analysis")).encode("utf-8")
        _FakeConn.send_error = None
        _FakeConn.on_send = None
        patcher = mock.patch.object(virustotal.http.client, "HTTPSConnection", _FakeConn)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _file(self, data: bytes, name: str = "big.bin") -> str:
        path = os.path.join(self.tmp, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def test_large_file_is_streamed_to_upload_url(self):
        data = bytes(range(40))
        path = self._file(data)
        progress: list[tuple[int, int]] = []
        url = "https://upload.virustotal.example/v3/files?token=abc"
        with mock.patch.object(virustotal, "DIRECT_UPLOAD_LIMIT", 8), \
                mock.patch.object(virustotal, "UPLOAD_CHUNK", 16):
            result = virustotal.upload_file(
                KEY, path, progress=lambda sent, total: progress.append((sent, total)), upload_url=url,
            )
        self.assertEqual(result, {"analysis_id": "big_analysis", "file_id": "", "size": 40})
        self.assertEqual(progress, [(16, 40), (32, 40), (40, 40)])
        self.assertEqual(len(_FakeConn.instances), 1)
        conn = _FakeConn.instances[0]
        self.assertEqual(conn.host, "upload.virustotal.example")
        self.assertEqual(conn.port, 443)
        self.assertEqual(conn.target, "/v3/files?token=abc")
        self.assertEqual(conn.method, "POST")
        self.assertEqual(conn.header("x-apikey"), KEY)
        self.assertEqual(conn.header("accept"), "application/json")
        self.assertEqual(conn.header("user-agent"), "totalityX")
        self.assertTrue(conn.header("content-type").startswith("multipart/form-data; boundary="))
        boundary = conn.header("content-type").split("boundary=", 1)[1]
        prefix, suffix = virustotal._multipart_parts({}, "big.bin", boundary)
        body = conn.body()
        self.assertEqual(body, prefix + data + suffix)
        self.assertEqual(int(conn.header("content-length")), len(body))
        self.assertTrue(conn.closed)
        self.assertEqual(conn.response_reads, 1)

    def test_large_file_requests_upload_url_when_not_given(self):
        path = self._file(b"0123456789")
        seen = []

        def fake_open(request, _timeout):
            seen.append(request)
            return FakeResponse({"data": "https://upload.virustotal.example/v3/files"})

        with mock.patch.object(virustotal, "DIRECT_UPLOAD_LIMIT", 4), \
                mock.patch.object(virustotal, "_open", side_effect=fake_open):
            result = virustotal.upload_file(KEY, path)
        self.assertEqual(result["analysis_id"], "big_analysis")
        self.assertEqual([r.full_url for r in seen], ["https://www.virustotal.com/api/v3/files/upload_url"])
        self.assertEqual(_FakeConn.instances[0].host, "upload.virustotal.example")
        self.assertEqual(_FakeConn.instances[0].target, "/v3/files")

    def test_stream_upload_http_errors(self):
        path = self._file(b"0123456789")
        for status, kind, part in ((413, "too_large", "слишком большой"), (500, "server", "HTTP 500"),
                                   (401, "auth", "Неверный ключ")):
            with self.subTest(status=status):
                _FakeConn.instances = []
                _FakeConn.status = status
                _FakeConn.raw = b'{"error": {"message": "stream failed"}}'
                with mock.patch.object(virustotal, "DIRECT_UPLOAD_LIMIT", 4):
                    with self.assertRaises(virustotal.VirusTotalError) as ctx:
                        virustotal.upload_file(KEY, path, upload_url="https://upload.example/v3/files")
                self.assertEqual(ctx.exception.kind, kind)
                self.assertIn(part, ctx.exception.message)
                self.assertTrue(_FakeConn.instances[0].closed)

    def test_stream_upload_network_error_closes_connection(self):
        path = self._file(b"0123456789")
        _FakeConn.send_error = OSError("connection dropped")
        with mock.patch.object(virustotal, "DIRECT_UPLOAD_LIMIT", 4):
            with self.assertRaises(virustotal.VirusTotalError) as ctx:
                virustotal.upload_file(KEY, path, upload_url="https://upload.example/v3/files")
        self.assertEqual(ctx.exception.kind, "network")
        self.assertIn("Не удалось загрузить файл в VirusTotal", ctx.exception.message)
        self.assertIn("connection dropped", ctx.exception.message)
        self.assertTrue(_FakeConn.instances[0].closed)

    def test_stream_upload_cancel_stops_midway(self):
        path = self._file(bytes(range(100)))
        cancel = threading.Event()

        def on_send(conn, _chunk):
            cancel.set()

        _FakeConn.on_send = on_send
        with mock.patch.object(virustotal, "DIRECT_UPLOAD_LIMIT", 4), \
                mock.patch.object(virustotal, "UPLOAD_CHUNK", 16):
            with self.assertRaises(virustotal.VirusTotalCancelled):
                virustotal.upload_file(KEY, path, upload_url="https://upload.example/v3/files", cancel=cancel)
        self.assertEqual(_FakeConn.instances[0].response_reads, 0)
        self.assertTrue(_FakeConn.instances[0].closed)
        self.assertEqual(len(_FakeConn.instances[0].sent), 1)  # only the multipart prefix; file bytes never sent

    def test_stream_upload_rejects_non_https_url(self):
        path = self._file(b"0123456789")
        with mock.patch.object(virustotal, "DIRECT_UPLOAD_LIMIT", 4):
            with self.assertRaises(virustotal.VirusTotalError) as ctx:
                virustotal.upload_file(KEY, path, upload_url="http://upload.example/v3/files")
        self.assertEqual(ctx.exception.kind, "bad_response")
        self.assertEqual(_FakeConn.instances, [])


# ---------------------------------------------------------------------------
# get_analysis / wait_for_analysis
# ---------------------------------------------------------------------------

def _analysis_payload(status: str = "completed", sha: str = SHA, with_results: bool = True) -> dict:
    attrs = {"status": status, "stats": _stats()}
    if with_results:
        attrs["results"] = _results()
    return {
        "data": {"id": "analysis_123", "type": "analysis", "attributes": attrs},
        "meta": {"file_info": {"sha256": sha}},
    }


class AnalysisTests(unittest.TestCase):
    def test_get_analysis_parses_results(self):
        seen = []

        def fake_open(request, _timeout):
            seen.append(request)
            return FakeResponse(_analysis_payload())

        with mock.patch.object(virustotal, "_open", side_effect=fake_open):
            analysis = virustotal.get_analysis(KEY, "abc_-=XYZ")
        self.assertEqual(seen[0].full_url, "https://www.virustotal.com/api/v3/analyses/abc_-%3DXYZ")
        self.assertEqual(analysis["status"], "completed")
        self.assertEqual(analysis["sha256"], SHA)
        self.assertEqual(analysis["stats"]["malicious"], 2)
        self.assertEqual(analysis["engines_total"], 7)
        self.assertEqual([d["engine"] for d in analysis["detections"]], ["EngineA", "EngineB", "EngineC"])

    def test_get_analysis_without_results_and_with_malformed_payload(self):
        with mock.patch.object(virustotal, "_open", return_value=FakeResponse(_analysis_payload(with_results=False))):
            analysis = virustotal.get_analysis(KEY, "analysis_123")
        self.assertEqual(analysis["engines_total"], 5)  # fallback: sum of stats
        self.assertEqual(analysis["detections"], [])

        minimal = {"data": {"id": "a", "attributes": {}}}
        with mock.patch.object(virustotal, "_open", return_value=FakeResponse(minimal)):
            analysis = virustotal.get_analysis(KEY, "analysis_123")
        self.assertEqual(analysis["status"], "")
        self.assertEqual(analysis["sha256"], "")
        self.assertEqual(analysis["engines_total"], 0)

        for bad in ({"data": "nope"}, {}):
            with self.subTest(bad=bad):
                with mock.patch.object(virustotal, "_open", return_value=FakeResponse(bad)):
                    with self.assertRaises(virustotal.VirusTotalError) as ctx:
                        virustotal.get_analysis(KEY, "analysis_123")
                self.assertEqual(ctx.exception.kind, "bad_response")

    def test_get_analysis_validates_arguments(self):
        with mock.patch.object(virustotal, "_open") as fake_open:
            for bad_id in ("", None, "has space", "../files/x", "id?x=1"):
                with self.subTest(bad_id=bad_id):
                    with self.assertRaises(virustotal.VirusTotalError) as ctx:
                        virustotal.get_analysis(KEY, bad_id)
                    self.assertEqual(ctx.exception.kind, "bad_request")
                    self.assertIn("Некорректный идентификатор", ctx.exception.message)
            with self.assertRaises(virustotal.VirusTotalError) as ctx:
                virustotal.get_analysis("", "analysis_123")
            self.assertEqual(ctx.exception.kind, "auth")
        fake_open.assert_not_called()

    def test_wait_for_analysis_polls_then_merges_file_report(self):
        queued = {"status": "queued", "sha256": "", "stats": {}, "engines_total": 0, "detections": []}
        completed = {"status": "completed", "sha256": SHA, "stats": _stats(), "engines_total": 7,
                     "detections": [{"engine": "EngineA", "category": "malicious", "result": "Trojan.A"}]}
        file_report = virustotal.normalize_file_report(_file_payload())
        file_report["source"] = "lookup"  # the helper must switch the source to "upload"
        events: list[dict] = []
        with mock.patch.object(virustotal, "get_analysis", side_effect=[queued, queued, completed]) as get_mock, \
                mock.patch.object(virustotal, "lookup_file", return_value=file_report) as lookup_mock:
            report = virustotal.wait_for_analysis(
                KEY, "analysis_123", SHA, poll_interval=0.01, max_wait=5.0, progress=events.append,
            )
        self.assertEqual(get_mock.call_count, 3)
        self.assertEqual([e["polls"] for e in events], [1, 2, 3])
        self.assertTrue(all(e["status"] == "polling" and isinstance(e["elapsed"], float) for e in events))
        lookup_mock.assert_called_once()
        self.assertEqual(lookup_mock.call_args.args, (KEY, SHA))
        self.assertEqual(report["source"], "upload")
        self.assertEqual(report["meaningful_name"], "sample.bin")
        self.assertEqual(len(report["detections"]), 3)

    def test_wait_for_analysis_falls_back_to_analysis_result(self):
        completed = {"status": "completed", "sha256": SHA, "stats": _stats(), "engines_total": 7,
                     "detections": [{"engine": "EngineA", "category": "malicious", "result": "Trojan.A"}]}
        for lookup in (None, virustotal.VirusTotalError("сервер недоступен", "server", 500)):
            with self.subTest(lookup=type(lookup).__name__):
                kwargs = {"side_effect": lookup} if isinstance(lookup, Exception) else {"return_value": lookup}
                with mock.patch.object(virustotal, "get_analysis", return_value=completed), \
                        mock.patch.object(virustotal, "lookup_file", **kwargs):
                    report = virustotal.wait_for_analysis(KEY, "analysis_123", SHA, poll_interval=0.01, max_wait=2.0)
                self.assertEqual(report["source"], "upload")
                self.assertEqual(report["sha256"], SHA)
                self.assertEqual(report["engines_total"], 7)
                self.assertEqual(report["stats"]["malicious"], 2)
                self.assertEqual(report["detections"][0]["result"], "Trojan.A")
                self.assertEqual(report["names"], [])
                self.assertIsNone(report["size"])
                self.assertEqual(report["gui_url"], f"https://www.virustotal.com/gui/file/{SHA}")

    def test_wait_for_analysis_uses_analysis_sha_when_none_given(self):
        completed = {"status": "completed", "sha256": SHA, "stats": _stats(), "engines_total": 7, "detections": []}
        with mock.patch.object(virustotal, "get_analysis", return_value=completed), \
                mock.patch.object(virustotal, "lookup_file", return_value=None) as lookup_mock:
            report = virustotal.wait_for_analysis(KEY, "analysis_123", "", poll_interval=0.01, max_wait=2.0)
        self.assertEqual(lookup_mock.call_args.args, (KEY, SHA))
        self.assertEqual(report["sha256"], SHA)

        completed_without_sha = {"status": "completed", "sha256": "", "stats": _stats(), "engines_total": 7,
                                 "detections": []}
        with mock.patch.object(virustotal, "get_analysis", return_value=completed_without_sha), \
                mock.patch.object(virustotal, "lookup_file") as lookup_mock:
            report = virustotal.wait_for_analysis(KEY, "analysis_123", "", poll_interval=0.01, max_wait=2.0)
        lookup_mock.assert_not_called()
        self.assertEqual(report["sha256"], "0" * 64)

    def test_wait_for_analysis_timeout(self):
        queued = {"status": "queued", "sha256": "", "stats": {}, "engines_total": 0, "detections": []}
        with mock.patch.object(virustotal, "get_analysis", return_value=queued) as get_mock:
            started = time.monotonic()
            with self.assertRaises(virustotal.VirusTotalError) as ctx:
                virustotal.wait_for_analysis(KEY, "analysis_123", SHA, poll_interval=0.01, max_wait=0.05)
            elapsed = time.monotonic() - started
        self.assertEqual(ctx.exception.kind, "timeout")
        self.assertIn("VirusTotal не завершил проверку", ctx.exception.message)
        self.assertIn("откройте отчёт на сайте", ctx.exception.message)
        self.assertGreaterEqual(get_mock.call_count, 1)
        self.assertLess(elapsed, 2.0)

    def test_wait_for_analysis_cancel(self):
        with mock.patch.object(virustotal, "get_analysis") as get_mock:
            cancel = threading.Event()
            cancel.set()
            with self.assertRaises(virustotal.VirusTotalCancelled):
                virustotal.wait_for_analysis(KEY, "analysis_123", SHA, progress=None, cancel=cancel)
            get_mock.assert_not_called()

        queued = {"status": "queued", "sha256": "", "stats": {}, "engines_total": 0, "detections": []}
        cancel = threading.Event()

        def progress(_info):
            cancel.set()

        with mock.patch.object(virustotal, "get_analysis", return_value=queued) as get_mock:
            started = time.monotonic()
            with self.assertRaises(virustotal.VirusTotalCancelled):
                virustotal.wait_for_analysis(
                    KEY, "analysis_123", SHA, poll_interval=5.0, max_wait=10.0, progress=progress, cancel=cancel,
                )
            elapsed = time.monotonic() - started
        self.assertEqual(get_mock.call_count, 1)
        self.assertLess(elapsed, 1.5)  # waiting was interrupted immediately

    def test_wait_for_analysis_requires_key(self):
        with mock.patch.object(virustotal, "get_analysis") as get_mock:
            with self.assertRaises(virustotal.VirusTotalError) as ctx:
                virustotal.wait_for_analysis("", "analysis_123")
        self.assertEqual(ctx.exception.kind, "auth")
        get_mock.assert_not_called()


# ---------------------------------------------------------------------------
# winapi.open_url
# ---------------------------------------------------------------------------

class OpenUrlTests(unittest.TestCase):
    def test_only_http_and_https_urls_are_opened(self):
        with mock.patch("webbrowser.open", return_value=True) as browser_open:
            for url in ("", None, "   ", "javascript:alert(1)", "file:///C:/Windows/win.ini", "ftp://example.com",
                        "data:text/html,hi", "C:\\Windows\\notepad.exe", "www.example.com"):
                with self.subTest(url=url):
                    self.assertFalse(winapi.open_url(url))
            browser_open.assert_not_called()
            self.assertTrue(winapi.open_url("https://www.virustotal.com/gui/file/" + SHA))
            browser_open.assert_called_once_with("https://www.virustotal.com/gui/file/" + SHA, new=2)
            browser_open.reset_mock()
            self.assertTrue(winapi.open_url("  http://example.com/page  "))
            browser_open.assert_called_once_with("http://example.com/page", new=2)

    def test_browser_failure_returns_false(self):
        with mock.patch("webbrowser.open", return_value=False):
            self.assertFalse(winapi.open_url("https://example.com"))
        with mock.patch("webbrowser.open", side_effect=RuntimeError("no browser")):
            self.assertFalse(winapi.open_url("https://example.com"))


# ---------------------------------------------------------------------------
# Config sanitization
# ---------------------------------------------------------------------------

class VirusTotalConfigTests(unittest.TestCase):
    def setUp(self):
        self._old_env = os.environ.get("TOTALITYX_DATA_DIR")
        self.data_dir = tempfile.mkdtemp(prefix="totalityx_vt_config_")
        os.environ["TOTALITYX_DATA_DIR"] = self.data_dir
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        if self._old_env is None:
            os.environ.pop("TOTALITYX_DATA_DIR", None)
        else:
            os.environ["TOTALITYX_DATA_DIR"] = self._old_env
        shutil.rmtree(self.data_dir, ignore_errors=True)

    def test_default_key_is_empty(self):
        self.assertIn("virustotal_api_key", config.DEFAULTS)
        self.assertEqual(config.DEFAULTS["virustotal_api_key"], "")
        self.assertEqual(config.load_config()["virustotal_api_key"], "")

    def test_valid_key_roundtrip(self):
        config.save_config(dict(config.DEFAULTS, virustotal_api_key=KEY))
        self.assertEqual(config.load_config()["virustotal_api_key"], KEY)

    def test_loaded_key_is_sanitized(self):
        for raw, expected in (("  \"" + KEY + "\"  ", KEY), ("not a key", ""), (12345, ""), (None, ""),
                              ("a" * 15, ""), ("b" * 64 + "!", "")):
            with self.subTest(raw=raw):
                paths.config_path().write_text(
                    json.dumps({"virustotal_api_key": raw}), encoding="utf-8",
                )
                self.assertEqual(config.load_config()["virustotal_api_key"], expected)

    def test_defaults_are_not_mutated(self):
        cfg = config.load_config()
        cfg["virustotal_api_key"] = KEY
        self.assertEqual(config.DEFAULTS["virustotal_api_key"], "")


# ---------------------------------------------------------------------------
# Settings page: VirusTotal card (offscreen UI)
# ---------------------------------------------------------------------------

class FakeMain:
    def __init__(self, cfg: dict):
        self.config = cfg
        self.applied: list[tuple] = []
        self.toasts: list[tuple[str, str]] = []

    def apply_config(self, restart_title: bool = False, initial: bool = False):
        self.applied.append((restart_title, initial))

    def notify(self, text: str, tone: str = "ok"):
        self.toasts.append((text, tone))

    def relaunch_as_admin(self):
        pass


class SettingsVirusTotalCardTests(unittest.TestCase):
    def setUp(self):
        self._old_env = os.environ.get("TOTALITYX_DATA_DIR")
        self.data_dir = tempfile.mkdtemp(prefix="totalityx_vt_settings_")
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
        return main, SettingsPage(main)

    def test_card_without_key(self):
        main, page = self._make_page()
        self.assertEqual(page.vt_key_edit.text(), "")
        self.assertEqual(page.vt_key_edit.echoMode(), QLineEdit.Password)
        self.assertFalse(page.vt_show_btn.isChecked())
        self.assertEqual(page.vt_show_btn.text(), "Показать")
        self.assertIn("Ключ не задан", page.vt_status_label.text())
        self.assertIn("Проверка файла", page.vt_status_label.text())
        self.assertFalse(page.vt_clear_btn.isEnabled())
        self.assertIn("virustotal.com", page.vt_get_btn.text())
        self.assertEqual(page.vt_get_btn.property("variant"), "link")
        self.assertTrue(page.vt_save_btn.isEnabled())
        self.assertEqual(main.toasts, [])
        self.assertEqual(main.applied, [])

    def test_card_with_saved_key_shows_mask_only_in_status(self):
        _main, page = self._make_page(dict(config.DEFAULTS, virustotal_api_key=KEY))
        self.assertEqual(page.vt_key_edit.text(), KEY)
        self.assertEqual(page.vt_key_edit.echoMode(), QLineEdit.Password)
        status = page.vt_status_label.text()
        self.assertIn("Ключ сохранён", status)
        self.assertIn("…a1b2", status)
        self.assertNotIn(KEY, status)
        self.assertTrue(page.vt_clear_btn.isEnabled())

    def test_show_button_toggles_echo_mode(self):
        _main, page = self._make_page(dict(config.DEFAULTS, virustotal_api_key=KEY))
        page.vt_show_btn.click()
        self.assertEqual(page.vt_key_edit.echoMode(), QLineEdit.Normal)
        self.assertEqual(page.vt_show_btn.text(), "Скрыть")
        page.vt_show_btn.click()
        self.assertEqual(page.vt_key_edit.echoMode(), QLineEdit.Password)
        self.assertEqual(page.vt_show_btn.text(), "Показать")

    def test_save_valid_key_sanitizes_and_persists(self):
        main, page = self._make_page()
        page.vt_key_edit.setText(f'  "{KEY}"  ')
        page.vt_save_btn.click()
        self.assertEqual(main.config["virustotal_api_key"], KEY)
        self.assertEqual(page.vt_key_edit.text(), KEY)
        self.assertEqual(config.load_config()["virustotal_api_key"], KEY)
        self.assertIn("Ключ сохранён", page.vt_status_label.text())
        self.assertIn("…a1b2", page.vt_status_label.text())
        self.assertTrue(page.vt_clear_btn.isEnabled())
        self.assertEqual(main.toasts[-1], ("Ключ API VirusTotal сохранён", "ok"))
        self.assertEqual(main.applied, [])  # saving the key must not restart/re-apply the theme

    def test_save_from_enter_key_and_duplicate(self):
        main, page = self._make_page()
        page.vt_key_edit.setText(KEY)
        page.vt_key_edit.returnPressed.emit()
        self.assertEqual(main.toasts[-1], ("Ключ API VirusTotal сохранён", "ok"))
        page.vt_save_btn.click()
        self.assertEqual(main.config["virustotal_api_key"], KEY)
        self.assertEqual(main.toasts[-1], ("Ключ API VirusTotal уже сохранён", "info"))

    def test_invalid_and_empty_keys_are_rejected(self):
        main, page = self._make_page()
        for raw in ("short", "ключ-из-кириллицы-12345", "bad!key@with#symbols", "abc def ghi jkl mno"):
            with self.subTest(raw=raw):
                page.vt_key_edit.setText(raw)
                page.vt_save_btn.click()
                text, tone = main.toasts[-1]
                self.assertEqual(tone, "bad")
                self.assertIn("некорректно", text)
                self.assertEqual(main.config["virustotal_api_key"], "")
                self.assertEqual(page.vt_key_edit.text(), raw)
                self.assertIn("Ключ не задан", page.vt_status_label.text())
        for raw in ("", "   "):
            with self.subTest(raw=raw):
                page.vt_key_edit.setText(raw)
                page.vt_save_btn.click()
                self.assertEqual(main.toasts[-1], ("Вставьте ключ API VirusTotal в поле", "warn"))
                self.assertEqual(main.config["virustotal_api_key"], "")
        self.assertFalse(paths.config_path().exists())

    def test_invalid_key_does_not_overwrite_saved_key(self):
        main, page = self._make_page(dict(config.DEFAULTS, virustotal_api_key=KEY))
        page.vt_key_edit.setText("broken")
        page.vt_save_btn.click()
        self.assertEqual(main.config["virustotal_api_key"], KEY)
        self.assertEqual(main.toasts[-1][1], "bad")
        self.assertIn("Ключ сохранён", page.vt_status_label.text())

    def test_clear_key(self):
        main, page = self._make_page(dict(config.DEFAULTS, virustotal_api_key=KEY))
        config.save_config(main.config)
        page.vt_clear_btn.click()
        self.assertEqual(page.vt_key_edit.text(), "")
        self.assertEqual(main.config["virustotal_api_key"], "")
        self.assertEqual(config.load_config()["virustotal_api_key"], "")
        self.assertIn("Ключ не задан", page.vt_status_label.text())
        self.assertFalse(page.vt_clear_btn.isEnabled())
        self.assertEqual(main.toasts[-1], ("Ключ API VirusTotal удалён", "ok"))

    def test_clear_without_saved_key_is_silent(self):
        main, page = self._make_page()
        page.vt_key_edit.setText("unsaved text")
        page._clear_vt_key()
        self.assertEqual(page.vt_key_edit.text(), "")
        self.assertEqual(main.toasts, [])
        self.assertIn("Ключ не задан", page.vt_status_label.text())

    def test_reset_restores_defaults_and_resyncs_vt_fields(self):
        main, page = self._make_page(dict(config.DEFAULTS, virustotal_api_key=KEY))
        page.vt_show_btn.setChecked(True)
        with mock.patch.object(settings_page_module, "confirm", return_value=True):
            page._reset()
        self.assertEqual(main.config["virustotal_api_key"], "")
        self.assertEqual(page.vt_key_edit.text(), "")
        self.assertEqual(page.vt_key_edit.echoMode(), QLineEdit.Password)
        self.assertEqual(page.vt_show_btn.text(), "Показать")
        self.assertFalse(page.vt_show_btn.isChecked())
        self.assertFalse(page.vt_clear_btn.isEnabled())
        self.assertIn("Ключ не задан", page.vt_status_label.text())
        self.assertEqual(main.toasts[-1], ("Настройки сброшены", "ok"))
        self.assertIn((True, False), main.applied)
        self.assertEqual(config.load_config()["virustotal_api_key"], "")

    def test_reset_cancelled_keeps_key(self):
        main, page = self._make_page(dict(config.DEFAULTS, virustotal_api_key=KEY))
        with mock.patch.object(settings_page_module, "confirm", return_value=False):
            page._reset()
        self.assertEqual(main.config["virustotal_api_key"], KEY)
        self.assertEqual(page.vt_key_edit.text(), KEY)

    def test_get_key_button_opens_virustotal_apikey_page(self):
        main, page = self._make_page()
        with mock.patch.object(winapi, "open_url", return_value=True) as open_url:
            page.vt_get_btn.click()
        open_url.assert_called_once_with(virustotal.API_KEY_URL)
        self.assertEqual(main.toasts, [])
        with mock.patch.object(winapi, "open_url", return_value=False):
            page.vt_get_btn.click()
        self.assertEqual(main.toasts[-1], ("Не удалось открыть ссылку в браузере", "bad"))


if __name__ == "__main__":
    unittest.main()
