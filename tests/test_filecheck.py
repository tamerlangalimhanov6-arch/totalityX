"""Tests for the deep file/folder check (VirusTotal-style report) and the FileCheck page.

Run:
    .venv\\Scripts\\python.exe -X utf8 -m unittest tests.test_filecheck -v
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import stat
import struct
import sys
import tempfile
import threading
import time
import types
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_SESSION_DATA = tempfile.mkdtemp(prefix="totalityx_filecheck_tests_")
os.environ["TOTALITYX_DATA_DIR"] = _SESSION_DATA

from totalityx.core import filecheck, logger, paths, peinfo, scanner, signatures, virustotal  # noqa: E402


def tearDownModule():
    import logging

    root = logging.getLogger("totalityx")
    for handler in list(root.handlers):
        handler.close()
        root.removeHandler(handler)
    shutil.rmtree(_SESSION_DATA, ignore_errors=True)


# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------

def _section(name: str, vsize: int = 0x1000, vaddr: int = 0x1000, raw_size: int = 0x200,
             raw_ptr: int = 0x400, chars: int = 0x60000020) -> dict:
    return {"name": name, "vsize": vsize, "vaddr": vaddr, "raw_size": raw_size, "raw_ptr": raw_ptr, "chars": chars}


def _make_pe(*sections, entry_point: int = 0x1000, pe64: bool = False,
             characteristics: int = 0x0102, machine: int = 0x14C) -> bytes:
    if not sections:
        sections = (_section(".text"),)
    opt_size = 240 if pe64 else 224
    buf = bytearray(0x40)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x40)
    buf += b"PE\x00\x00" + struct.pack("<HHIIIHH", machine, len(sections), 0, 0, 0, opt_size, characteristics)
    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, 0x20B if pe64 else 0x10B)
    struct.pack_into("<I", opt, 16, entry_point)
    buf += opt
    for sec in sections:
        buf += sec["name"].encode("latin-1")[:8].ljust(8, b"\x00")
        buf += struct.pack("<IIII", sec["vsize"], sec["vaddr"], sec["raw_size"], sec["raw_ptr"])
        buf += b"\x00" * 12
        buf += struct.pack("<I", sec["chars"])
    return bytes(buf)


def _zip_bytes(entries: dict, compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as zf:
        for name, data in entries.items():
            if name.endswith("/"):
                zf.writestr(zipfile.ZipInfo(name), b"")
            else:
                zf.writestr(name, data)
    return buf.getvalue()


def _mark_encrypted(data: bytes, entry_name: str) -> bytes:
    raw = bytearray(data)
    name = entry_name.encode("utf-8")
    for sig, flag_off, fn_len_off, fn_off in (
        (b"PK\x03\x04", 6, 26, 30), (b"PK\x01\x02", 8, 28, 46),
    ):
        pos = 0
        while True:
            idx = raw.find(sig, pos)
            if idx < 0:
                break
            fn_len = struct.unpack_from("<H", raw, idx + fn_len_off)[0]
            if bytes(raw[idx + fn_off: idx + fn_off + fn_len]) == name:
                flags = struct.unpack_from("<H", raw, idx + flag_off)[0]
                struct.pack_into("<H", raw, idx + flag_off, flags | 0x1)
            pos = idx + 4
    return bytes(raw)


def _corrupt_first_entry(data: bytes) -> bytes:
    """Flip a byte in the compressed data of the first local file header."""
    raw = bytearray(data)
    idx = raw.find(b"PK\x03\x04")
    fn_len = struct.unpack_from("<H", raw, idx + 26)[0]
    ex_len = struct.unpack_from("<H", raw, idx + 28)[0]
    raw[idx + 30 + fn_len + ex_len] ^= 0xFF
    return bytes(raw)


def _threat_rule(rule_id: str = "test_hash", name: str = "Тестовая угроза", severity: str = "high") -> dict:
    return {
        "id": rule_id, "name": name, "severity": severity, "category": "Сигнатура",
        "description": "Совпадение с тестовой хэш-сигнатурой (безвредные данные).",
    }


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


class FileCheckTestBase(unittest.TestCase):
    def setUp(self):
        self._old_env = os.environ.get("TOTALITYX_DATA_DIR")
        self.data_dir = tempfile.mkdtemp(prefix="totalityx_fc_data_")
        self.work = Path(tempfile.mkdtemp(prefix="totalityx_fc_work_"))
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

    def _hash_rule(self, data: bytes, rule_id: str = "test_hash", name: str = "Тестовая угроза",
                   severity: str = "high") -> dict:
        digest = hashlib.sha256(data).hexdigest()
        rule = _threat_rule(rule_id, name, severity)
        patcher = mock.patch.dict(signatures.HASH_SIGNATURES, {digest: rule})
        patcher.start()
        self.addCleanup(patcher.stop)
        return rule


# ---------------------------------------------------------------------------
# Small helpers / verdict aggregation
# ---------------------------------------------------------------------------

class HelperTests(unittest.TestCase):
    def test_format_size(self):
        cases = {
            0: "0 байт", 1: "1 байт", 1023: "1 023 байт",
            1024: "1,00 КБ (1 024 байт)", 1536: "1,50 КБ (1 536 байт)",
            1024 ** 2: "1,00 МБ (1 048 576 байт)",
            1024 ** 3: "1,00 ГБ (1 073 741 824 байт)",
            2 * 1024 ** 4: "2,00 ТБ (2 199 023 255 552 байт)",
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(filecheck.format_size(value), expected)
        self.assertEqual(filecheck.format_size(None), "0 байт")

    def test_shannon_entropy_bytes(self):
        self.assertEqual(filecheck.shannon_entropy_bytes(b""), 0.0)
        self.assertEqual(filecheck.shannon_entropy_bytes(b"\x00" * 100), 0.0)
        self.assertAlmostEqual(filecheck.shannon_entropy_bytes(bytes(range(256))), 8.0, places=6)
        self.assertAlmostEqual(filecheck.shannon_entropy_bytes(b"ab" * 50), 1.0, places=6)

    def test_hexdump(self):
        self.assertEqual(filecheck._hexdump(b""), [])
        rows = filecheck._hexdump(b"Hello, world! 1234567890")
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["offset"], 0)
        self.assertEqual(rows[0]["hex"], "48 65 6C 6C 6F 2C 20 77  6F 72 6C 64 21 20 31 32")
        self.assertEqual(rows[0]["ascii"], "Hello, world! 12")
        self.assertEqual(rows[1]["offset"], 16)
        self.assertEqual(rows[1]["ascii"], "34567890")
        # Only the first HEXDUMP_BYTES bytes are rendered.
        rows = filecheck._hexdump(bytes(range(256)) * 2)
        self.assertEqual(len(rows), filecheck.HEXDUMP_BYTES // 16)
        self.assertEqual(rows[-1]["offset"], filecheck.HEXDUMP_BYTES - 16)

    def test_ordered_matches_and_aggregate(self):
        matches = [
            {"rule": "heur:double_extension", "name": "Двойное расширение", "severity": "medium",
             "category": "Эвристика имени", "reason": "Причина 1"},
            {"rule": "heur:script:hidden_bypass", "name": "Скрытый запуск", "severity": "medium",
             "category": "Эвристика скриптов", "reason": "Причина 2"},
            {"rule": "heur:script:encoded", "name": "Скрытый запуск", "severity": "medium",
             "category": "Эвристика скриптов", "reason": "Причина 1"},
            {"rule": "test_hash", "name": "Угроза", "severity": "high",
             "category": "Сигнатура", "reason": "Причина 3"},
        ]
        ordered = filecheck._ordered_matches(matches)
        self.assertEqual([m["rule"] for m in ordered],
                         ["test_hash", "heur:script:hidden_bypass", "heur:script:encoded", "heur:double_extension"])
        self.assertIsNone(filecheck._aggregate([], "loc"))
        agg = filecheck._aggregate(matches, r"C:\Temp\file.exe")
        self.assertEqual(agg["severity"], "high")
        self.assertEqual(agg["severity_ru"], "Угроза")
        self.assertEqual(agg["name"], "Угроза")
        self.assertEqual(agg["names"], ["Угроза", "Скрытый запуск", "Двойное расширение"])
        self.assertEqual(agg["rules"], ["test_hash", "heur:script:hidden_bypass", "heur:script:encoded",
                                        "heur:double_extension"])
        self.assertEqual(agg["reason"], "Причина 3; Причина 2; Причина 1")
        self.assertEqual(agg["location"], r"C:\Temp\file.exe")
        self.assertIsNone(agg["entry"])
        self.assertEqual(len(agg["matches"]), 4)

    def test_verdict_from_detections(self):
        self.assertEqual(filecheck._verdict_from_detections([]), "clean")
        self.assertEqual(filecheck._verdict_from_detections([{"severity": "medium"}]), "suspicious")
        self.assertEqual(filecheck._verdict_from_detections([{"severity": "medium"}, {"severity": "high"}]), "threat")

    def test_emit_ignores_none_and_broken_callbacks(self):
        filecheck._emit(None, {"a": 1})
        seen = []
        filecheck._emit(seen.append, {"a": 1})
        self.assertEqual(seen, [{"a": 1}])

        def broken(_payload):
            raise RuntimeError("callback is gone")

        filecheck._emit(broken, {"a": 1})  # must not raise


# ---------------------------------------------------------------------------
# File type detection / text heuristics
# ---------------------------------------------------------------------------

class TypeDetectionTests(unittest.TestCase):
    def test_magic_based_types(self):
        cases = [
            ("a.rar", b"Rar!\x1a\x07\x00abc", "RAR-архив", "Rar!"),
            ("a.7z", b"7z\xbc\xaf\x27\x1cabc", "Архив 7-Zip", "7z"),
            ("a.gz", b"\x1f\x8babc", "Сжатый файл GZIP", "1F 8B"),
            ("a.bz2", b"BZh9abc", "Сжатый файл bzip2", "BZh"),
            ("a.pdf", b"%PDF-1.7\nabc", "PDF-документ", "%PDF-"),
            ("a.png", b"\x89PNG\r\n\x1a\nabc", "Изображение PNG", "PNG"),
            ("a.jpg", b"\xff\xd8\xff\xe0abc", "Изображение JPEG", "FF D8 FF"),
            ("a.gif", b"GIF89aabc", "Изображение GIF", "GIF"),
            ("a.bmp", b"BMabc", "Изображение BMP", "BM"),
            ("a.wav", b"RIFF\x00\x00\x00\x00WAVEfmt ", "Звук WAV", "RIFF/WAVE"),
            ("a.avi", b"RIFF\x00\x00\x00\x00AVI LIST", "Видео AVI", "RIFF/AVI"),
            ("a.webp", b"RIFF\x00\x00\x00\x00WEBPVP8 ", "Изображение WebP", "RIFF/WEBP"),
            ("a.ico", b"\x00\x00\x01\x00abc", "Значок Windows (ICO)", "00 00 01 00"),
            ("a.mp3", b"ID3\x03abc", "Аудиофайл MP3", "MP3"),
            ("a.mp4", b"\x00\x00\x00\x18ftypmp42", "Медиафайл ISO BMFF (MP4 / MOV и др.)", "ftyp"),
            ("a.ogg", b"OggSabc", "Медиафайл Ogg", "OggS"),
            ("a.flac", b"fLaCabc", "Аудиофайл FLAC", "fLaC"),
            ("a.sqlite", b"SQLite format 3\x00abc", "База данных SQLite", "SQLite format 3"),
            ("a.elf", b"\x7fELFabc", "Исполняемый файл Linux/Unix (ELF)", "ELF"),
            ("a.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1abc", "Документ OLE (DOC / XLS / MSI и др.)", "OLE Compound File"),
            ("a.lnk", b"L\x00\x00\x00\x01\x14\x02\x00abc", "Ярлык Windows (LNK)", "Shell Link"),
            ("a.lnk", b"anything", "Ярлык Windows (LNK)", "Shell Link"),
            ("a.reg", b"Windows Registry Editor Version 5.00\r\n", "Файл реестра Windows", "REG"),
        ]
        for name, head, label, magic in cases:
            with self.subTest(name=name, head=head[:8]):
                info = filecheck._detect_type(head, name, None, len(head))
                self.assertEqual(info["label"], label)
                self.assertEqual(info["magic"], magic)
                self.assertFalse(info["is_pe"])

    def test_zip_container_labels(self):
        cases = {
            "a.zip": "ZIP-архив", "a.docx": "Документ Microsoft Office (ZIP-контейнер)",
            "a.xlsx": "Документ Microsoft Office (ZIP-контейнер)", "a.jar": "Архив Java (JAR)",
            "a.apk": "Пакет Android (APK)", "a.odt": "Документ OpenDocument (ZIP-контейнер)",
            "a.whl": "Пакет Python (ZIP-контейнер)",
        }
        for name, label in cases.items():
            with self.subTest(name=name):
                info = filecheck._detect_type(b"PK\x03\x04rest", name, None, 10)
                self.assertEqual(info["label"], label)
                self.assertTrue(info["is_zip"])
                self.assertEqual(info["magic"], "PK (ZIP)")
                self.assertEqual(info["mime"], "application/zip")

    def test_text_formats_and_encodings(self):
        cases = [
            ("a.txt", "Привет мир, это текст".encode("cp1251"), "Текстовый файл", "Windows-1251", "текст"),
            ("a.txt", b"\xff\xfe" + "hello".encode("utf-16-le"), "Текстовый файл", "UTF-16 LE", "текст"),
            ("a.txt", b"\xfe\xff" + "hello".encode("utf-16-be"), "Текстовый файл", "UTF-16 BE", "текст"),
            ("a.txt", b"h\x00e\x00l\x00l\x00o\x00", "Текстовый файл", "UTF-16 LE", "текст"),
            ("a.txt", b"hello world\n", "Текстовый файл", "UTF-8", "текст"),
            ("a.json", b'{"a": 1}', "Документ JSON", "UTF-8", "JSON"),
            ("a.html", b"<html><body>x</body></html>", "Веб-страница HTML", "UTF-8", "HTML"),
            ("a.html", b"<!DOCTYPE html><p>x</p>", "Веб-страница HTML", "UTF-8", "HTML"),
            ("a.xml", b'<?xml version="1.0"?><a/>', "Документ XML", "UTF-8", "XML"),
            ("a.ps1", b"Write-Host hello", "Сценарий PowerShell", "UTF-8", "текст"),
            ("a.vbs", b"MsgBox 1", "Сценарий VBScript", "UTF-8", "текст"),
        ]
        for name, head, label, encoding, magic in cases:
            with self.subTest(name=name, head=head[:12]):
                info = filecheck._detect_type(head, name, None, len(head))
                self.assertEqual(info["label"], label)
                self.assertEqual(info["encoding"], encoding)
                self.assertEqual(info["magic"], magic)
                self.assertTrue(info["is_text"])

    def test_empty_file_binary_and_office_text(self):
        info = filecheck._detect_type(b"", "empty.bin", None, 0)
        self.assertEqual(info["label"], "Пустой файл")
        self.assertEqual(info["magic"], "—")
        self.assertTrue(info["is_text"])
        info = filecheck._detect_type(b"", "noext", None, 0)
        self.assertEqual(info["ext_label"], "без расширения")
        info = filecheck._detect_type(bytes(range(256)) * 2, "a.bin", None, 512)
        self.assertEqual(info["label"], "Двоичный файл (тип не распознан)")
        self.assertEqual(info["magic"], "не распознан")
        self.assertFalse(info["is_text"])
        self.assertEqual(filecheck._detect_type(b"hello", "a.ps1", None, 5)["ext_label"], ".ps1")

    def test_script_and_driver_labels_for_binary_files(self):
        for name, label in ((".msi", "Установочный пакет Windows Installer"), (".msp", "Патч Windows Installer"),
                            (".sys", "Драйвер Windows"), (".drv", "Драйвер Windows")):
            with self.subTest(name=name):
                data = b"\x00\x01\x02binary" * 4
                info = filecheck._detect_type(data, "x" + name, None, len(data))
                self.assertEqual(info["label"], label)
                self.assertTrue(name in filecheck.SCRIPT_LABELS)

    def test_pe_types(self):
        pe32 = {"is_64": False, "is_dll": False}
        pe64 = {"is_64": True, "is_dll": False}
        dll = {"is_64": True, "is_dll": True}
        cases = [
            ("x.exe", pe32, "Исполняемый файл (PE32)", "MZ / PE (PE32)"),
            ("x.exe", pe64, "Исполняемый файл (PE32+)", "MZ / PE (PE32+)"),
            ("x.dll", dll, "Библиотека DLL (PE32+)", "MZ / PE (PE32+)"),
            ("x.sys", pe32, "Драйвер Windows (PE32)", "MZ / PE (PE32)"),
        ]
        for name, pe, label, magic in cases:
            with self.subTest(name=name, pe=pe):
                info = filecheck._detect_type(b"MZ" + b"\x00" * 40, name, pe, 100)
                self.assertEqual(info["label"], label)
                self.assertEqual(info["magic"], magic)
                self.assertTrue(info["is_pe"])
                self.assertEqual(info["mime"], "application/vnd.microsoft.portable-executable")
        info = filecheck._detect_type(b"MZ" + b"\x00" * 40, "x.exe", None, 100)
        self.assertEqual(info["label"], "MZ-программа (заголовок PE не найден или повреждён)")
        self.assertEqual(info["magic"], "MZ")
        self.assertFalse(info["is_pe"])

    def test_is_probably_text(self):
        self.assertEqual(filecheck._is_probably_text(b""), (True, ""))
        self.assertEqual(filecheck._is_probably_text(b"\xff\xfehello"), (True, "UTF-16 LE"))
        self.assertEqual(filecheck._is_probably_text(b"\xfe\xffhello"), (True, "UTF-16 BE"))
        self.assertEqual(filecheck._is_probably_text(b"\x00\x01\x02"), (False, ""))
        self.assertEqual(filecheck._is_probably_text("Привет, мир!".encode("cp1251"))[1], "Windows-1251")
        utf8 = "тест " * 20
        raw = utf8.encode("utf-8")
        self.assertEqual(filecheck._is_probably_text(raw + "я".encode("utf-8")[:1]), (True, "UTF-8"))
        self.assertTrue(filecheck._is_probably_text(b"plain ascii text")[0])


# ---------------------------------------------------------------------------
# Strings extraction
# ---------------------------------------------------------------------------

class StringsTests(FileCheckTestBase):
    def test_empty_data(self):
        result = filecheck._extract_strings(b"")
        self.assertEqual(result, filecheck._empty_strings())
        self.assertEqual(result["extracted_total"], 0)
        self.assertEqual(result["scan_bytes"], 0)
        self.assertFalse(result["truncated"])

    def test_indicator_categories(self):
        data = (
            b"http://evil.example/a.exe http://1.2.3.4/x test@example.com "
            b"HKEY_CURRENT_USER\\Software\\Run C:\\Windows\\System32\\cmd.exe "
            b"powershell -enc AAAA " + b"\x00" * 20
        )
        result = filecheck._extract_strings(data)
        self.assertEqual(result["urls"], ["http://evil.example/a.exe", "http://1.2.3.4/x"])
        self.assertEqual(result["ips"], ["1.2.3.4"])
        self.assertEqual(result["emails"], ["test@example.com"])
        self.assertEqual(result["registry"], ["HKEY_CURRENT_USER\\Software\\Run"])
        self.assertEqual(result["paths"], ["C:\\Windows\\System32\\cmd.exe"])
        self.assertEqual(len(result["suspicious"]), 2)
        self.assertIn("[URL с IP-адресом]", result["suspicious"][0])
        self.assertIn("[PowerShell]", result["suspicious"][1])
        self.assertEqual(result["extracted_total"], 1)
        self.assertEqual(result["scan_bytes"], len(data))
        self.assertFalse(result["truncated"])

    def test_utf16_strings_are_extracted(self):
        text = "see http://wide.example/path and visit 10.0.0.5 now"
        data = text.encode("utf-16-le") + b"\x00\x00"
        result = filecheck._extract_strings(data)
        self.assertIn("http://wide.example/path", result["urls"])
        self.assertIn("10.0.0.5", result["ips"])

    def test_deduplication_and_special_ip_filtering(self):
        data = (
            b"http://dup.example/x\nhttp://dup.example/x\n"
            b"0.0.0.0 255.255.255.255 192.168.1.10 192.168.1.10"
        )
        result = filecheck._extract_strings(data)
        self.assertEqual(result["urls"].count("http://dup.example/x"), 1)
        self.assertEqual(result["ips"], ["192.168.1.10"])

    def test_url_cleanup_and_truncation(self):
        long_url = "http://example.com/" + "a" * 400
        data = ("See http://example.com/page. Also " + long_url + "!").encode()
        result = filecheck._extract_strings(data)
        self.assertEqual(result["urls"][0], "http://example.com/page")
        self.assertEqual(len(result["urls"][1]), 298)
        self.assertTrue(result["urls"][1].endswith("…"))

    def test_suspicious_keywords(self):
        data = b"\x00".join((
            b"vssadmin delete shadows /all /quiet",
            b"sekurlsa::logonpasswords",
            b"Invoke-WebRequest http://x",
        ))
        tags = filecheck._extract_strings(data)["suspicious"]
        joined = "\n".join(tags)
        self.assertIn("[Теневые копии]", joined)
        self.assertIn("[Учётные данные]", joined)
        self.assertIn("[PowerShell]", joined)

    def test_limits_and_truncation(self):
        data = b"http://a.example/1 http://b.example/2 http://c.example/3"
        with mock.patch.object(filecheck, "MAX_STRINGS_PER_CATEGORY", 2):
            result = filecheck._extract_strings(data)
        self.assertEqual(result["urls"], ["http://a.example/1", "http://b.example/2"])
        self.assertEqual(result["extracted_total"], 1)

        with mock.patch.object(filecheck, "MAX_STRINGS_EXTRACT", 1):
            result = filecheck._extract_strings(b"aaaaaaaa\x00bbbbbbbb\x00cccccccc")
        self.assertEqual(result["extracted_total"], 1)
        self.assertTrue(result["truncated"])

        with mock.patch.object(filecheck, "MAX_STRING_SCAN_BYTES", 12):
            result = filecheck._extract_strings(b"abcdefghijklmnopqrstuvwxyz")
        self.assertEqual(result["scan_bytes"], 12)
        self.assertTrue(result["truncated"])

        with mock.patch.object(filecheck, "MAX_SUSPICIOUS_STRINGS", 1):
            result = filecheck._extract_strings(b"http://1.1.1.1/a http://2.2.2.2/b")
        self.assertEqual(len(result["suspicious"]), 1)

    def test_strings_are_informational_and_do_not_change_verdict(self):
        path = self._write("links.txt", b"see http://1.2.3.4/payload and net user admin")
        report = filecheck._check_file(str(path))
        self.assertEqual(report["verdict"], "clean")
        self.assertEqual(report["detections"], [])
        self.assertIn("http://1.2.3.4/payload", report["strings"]["urls"])
        self.assertTrue(report["strings"]["suspicious"])


# ---------------------------------------------------------------------------
# PE helpers (peinfo)
# ---------------------------------------------------------------------------

class PeInfoTests(unittest.TestCase):
    def test_parse_pe_extended_sections_and_labels(self):
        pe = _make_pe(
            _section(".text"),
            _section(".data", vaddr=0x2000, raw_ptr=0x600, raw_size=0x200, chars=0xC0000040),
        )
        full = pe.ljust(0x400, b"\x00") + bytes(range(256)) * 4
        result = peinfo.parse_pe_extended(full[:0x400], lambda off, n: full[off:off + n], len(full))
        self.assertIsNotNone(result)
        self.assertEqual(result["machine"], 0x14C)
        self.assertEqual(result["machine_label"], "x86 (32-бит)")
        self.assertFalse(result["is_64"])
        self.assertFalse(result["is_dll"])
        self.assertEqual(result["entry_point"], 0x1000)
        self.assertEqual(result["subsystem_label"], "неизвестная (0)")
        self.assertEqual(result["characteristics"], ["EXECUTABLE_IMAGE", "32BIT_MACHINE"])
        self.assertEqual(result["imports"], [])
        self.assertEqual(result["imports_truncated"], False)
        self.assertEqual(result["suspicious_imports"], [])
        sections = result["sections"]
        self.assertEqual([s["name"] for s in sections], [".text", ".data"])
        self.assertEqual(sections[0]["perms"], "R-X")
        self.assertEqual(sections[0]["kinds"], ["Код"])
        self.assertEqual(sections[0]["entropy"], 8.0)
        self.assertEqual(sections[1]["perms"], "RW-")
        self.assertEqual(sections[1]["kinds"], ["Данные"])
        self.assertEqual(sections[1]["raw_pointer"], 0x600)

    def test_parse_pe_extended_pe64(self):
        pe = _make_pe(pe64=True, machine=0x8664, characteristics=0x2022)
        result = peinfo.parse_pe_extended(pe, lambda off, n: pe[off:off + n], len(pe))
        self.assertTrue(result["is_64"])
        self.assertEqual(result["machine_label"], "x64 (64-бит)")
        self.assertEqual(result["entry_point"], 0x1000)
        self.assertIsNone(result["sections"][0]["entropy"])  # raw data is outside the buffer

    def test_parse_pe_extended_section_permissions(self):
        cases = {0x60000020: ("R-X", ["Код"]), 0x40000040: ("R--", ["Данные"]),
                 0xE0000020: ("RWX", ["Код"]), 0x00000000: ("---", []), 0x80000000: ("-W-", [])}
        for chars, (perms, kinds) in cases.items():
            with self.subTest(chars=hex(chars)):
                pe = _make_pe(_section("X", chars=chars))
                result = peinfo.parse_pe_extended(pe, lambda off, n: b"", len(pe))
                self.assertEqual(result["sections"][0]["perms"], perms)
                self.assertEqual(result["sections"][0]["kinds"], kinds)

    def test_parse_pe_extended_handles_malformed_input(self):
        self.assertIsNone(peinfo.parse_pe_extended(b"", lambda off, n: b"", 0))
        self.assertIsNone(peinfo.parse_pe_extended(b"MZ" * 40, lambda off, n: b"", 80))


# ---------------------------------------------------------------------------
# Single file checks
# ---------------------------------------------------------------------------

class SingleFileCheckTests(FileCheckTestBase):
    def test_clean_text_file_report(self):
        data = b"Hello, clean world!\nSecond line.\n"
        path = self._write("notes.txt", data)
        report = filecheck.check_file(str(path))
        self.assertEqual(report["kind"], "file")
        self.assertEqual(Path(report["path"]), path.resolve())
        self.assertEqual(report["name"], "notes.txt")
        self.assertEqual(report["dir"], str(path.resolve().parent))
        self.assertEqual(report["size"], len(data))
        self.assertEqual(report["size_human"], f"{len(data)} байт")
        self.assertEqual(report["read_bytes"], len(data))
        self.assertEqual(report["analyzed_bytes"], len(data))
        self.assertFalse(report["truncated"])
        self.assertEqual(report["hashes"], {
            "md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(),
        })
        self.assertAlmostEqual(report["entropy"], filecheck.shannon_entropy_bytes(data), places=3)
        self.assertEqual(report["entropy_bytes"], len(data))
        self.assertEqual(report["type"]["label"], "Текстовый файл")
        self.assertEqual(report["type"]["encoding"], "UTF-8")
        self.assertTrue(report["type"]["is_text"])
        self.assertIsNone(report["pe"])
        self.assertIsNone(report["version"])
        self.assertIsNone(report["signature"])
        self.assertIsNone(report["zip"])
        self.assertEqual(report["verdict"], "clean")
        self.assertEqual(report["verdict_ru"], "Чисто")
        self.assertEqual(report["matches"], [])
        self.assertEqual(report["detections"], [])
        self.assertIsNone(report["error"])
        self.assertFalse(report["cancelled"])
        self.assertEqual(report["notes"], [])
        self.assertGreaterEqual(report["duration"], 0.0)
        self.assertTrue(report["generated_at"].endswith(" UTC"))
        self.assertTrue(report["hexdump"])
        self.assertEqual(report["hexdump"][0]["offset"], 0)
        self.assertTrue(report["strings"]["extracted_total"] >= 1)
        # Read-only: the file must be untouched.
        self.assertEqual(path.read_bytes(), data)
        # Journal entry.
        entries = logger.read_actions(limit=5)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["action"], "Проверка файла")
        self.assertTrue(entries[0]["ok"])
        details = entries[0]["details"]
        self.assertIn(f"объект: {report['path']}", details)
        self.assertIn("вердикт: Чисто", details)
        self.assertIn("обнаружений: 0", details)
        self.assertIn(f"размер: {len(data)} байт", details)

    def test_empty_file(self):
        path = self._write("empty.txt", b"")
        report = filecheck.check_file(str(path))
        self.assertEqual(report["size"], 0)
        self.assertEqual(report["size_human"], "0 байт")
        self.assertEqual(report["type"]["label"], "Пустой файл")
        self.assertEqual(report["type"]["magic"], "—")
        self.assertEqual(report["hexdump"], [])
        self.assertEqual(report["strings"]["scan_bytes"], 0)
        self.assertEqual(report["strings"]["extracted_total"], 0)
        self.assertEqual(report["verdict"], "clean")
        self.assertEqual(report["entropy"], 0.0)

    def test_missing_path_and_directory_as_file(self):
        missing = self.work / "nope.txt"
        report = filecheck.check_file(str(missing))
        self.assertEqual(report["verdict"], "error")
        self.assertEqual(report["verdict_ru"], "Не удалось проверить")
        self.assertIn("Не удалось получить сведения о файле", report["error"])
        self.assertEqual(report["hashes"], {"md5": "", "sha1": "", "sha256": ""})
        report = filecheck.check_file(str(self.work))
        self.assertEqual(report["verdict"], "error")
        self.assertIn("Путь не является обычным файлом", report["error"])

    def test_suspicious_double_extension(self):
        path = self._write("report.pdf.exe", b"plain harmless content")
        report = filecheck.check_file(str(path))
        self.assertEqual(report["verdict"], "suspicious")
        self.assertEqual(report["verdict_ru"], "Подозрительно")
        self.assertEqual(len(report["detections"]), 1)
        det = report["detections"][0]
        self.assertEqual(det["severity"], "medium")
        self.assertEqual(det["severity_ru"], "Подозрение")
        self.assertEqual(det["name"], "Двойное расширение")
        self.assertEqual(det["category"], "Эвристика имени")
        self.assertEqual(det["rules"], ["heur:double_extension"])
        self.assertEqual(det["location"], report["path"])
        self.assertIsNone(det["entry"])
        self.assertIn(".pdf", det["reason"])
        self.assertIn(".exe", det["reason"])
        self.assertEqual(len(det["matches"]), 1)
        self.assertEqual(report["matches"][0]["rule"], "heur:double_extension")
        entries = logger.read_actions(limit=3)
        self.assertIn("вердикт: Подозрительно", entries[0]["details"])
        self.assertIn("обнаружений: 1", entries[0]["details"])
        self.assertIn("найдено: Двойное расширение", entries[0]["details"])

    def test_threat_from_hash_signature(self):
        data = b"harmless bytes with a custom hash signature"
        path = self._write("payload.bin", data)
        rule = self._hash_rule(data, "test_hash", "Тестовая угроза")
        report = filecheck.check_file(str(path))
        self.assertEqual(report["verdict"], "threat")
        self.assertEqual(report["verdict_ru"], "Угроза")
        self.assertEqual(len(report["detections"]), 1)
        det = report["detections"][0]
        self.assertEqual(det["severity"], "high")
        self.assertEqual(det["name"], "Тестовая угроза")
        self.assertEqual(det["rules"], ["test_hash"])
        self.assertIn("хэш-сигнатурой", det["reason"])
        self.assertEqual(det["location"], report["path"])
        self.assertEqual([m["rule"] for m in report["matches"]], ["test_hash"])
        self.assertEqual(rule["id"], "test_hash")

    def test_medium_hash_rule_gives_suspicious_verdict(self):
        data = b"harmless bytes with medium rule"
        path = self._write("payload.bin", data)
        self._hash_rule(data, "medium_rule", "Тестовое подозрение", severity="medium")
        report = filecheck.check_file(str(path))
        self.assertEqual(report["verdict"], "suspicious")
        self.assertEqual(report["detections"][0]["severity"], "medium")

    def test_hash_rule_is_not_duplicated_when_engine_already_reported_it(self):
        data = b"harmless bytes engine also returns rule"
        path = self._write("payload.bin", data)
        self._hash_rule(data, "dup_rule", "Дублирующая сигнатура")
        existing = {"rule": "dup_rule", "name": "Дублирующая сигнатура", "severity": "high",
                    "category": "Сигнатура", "reason": "Причина движка"}
        with mock.patch.object(filecheck, "_scan_buffer", return_value=[existing]):
            report = filecheck.check_file(str(path))
        self.assertEqual([m["rule"] for m in report["matches"]], ["dup_rule"])
        self.assertEqual(report["matches"][0]["reason"], "Причина движка")
        self.assertEqual(report["verdict"], "threat")

    def test_pe_packer_high_entropy_version_and_signature(self):
        pe = _make_pe(
            _section("UPX0", vaddr=0x1000, raw_size=0, raw_ptr=0),
            _section("UPX1", vaddr=0x2000, raw_size=0x400, raw_ptr=0x400),
            entry_point=0x2000,
        )
        pe = pe.ljust(0x400, b"\x00") + bytes((i * 37 + 11) % 256 for i in range(0x400))
        path = self._write("packed.exe", pe)
        version = {
            "fixed": {
                "file_version": "1.2.3.4", "product_version": "1.2.0.0", "file_flags": ["Debug"],
                "file_type": "Приложение", "file_subtype_label": "32-разрядная",
            },
            "strings": {"CompanyName": "Test Co", "FileDescription": "Test App"},
        }
        signature = {
            "state": "valid", "label": "Подпись действительна", "trusted": True, "signer": "Test Co",
            "issuer": "Test CA", "thumbprint": "AB" * 20, "not_before": "2026-01-01",
            "not_after": "2027-01-01", "code": 0, "offline_revocation": True,
        }
        with mock.patch.object(peinfo, "get_version_info", return_value=version) as ver_mock, \
                mock.patch.object(peinfo, "verify_signature", return_value=signature) as sig_mock:
            report = filecheck.check_file(str(path))
        ver_mock.assert_called_once_with(str(path.resolve()))
        sig_mock.assert_called_once_with(str(path.resolve()))
        self.assertEqual(report["pe"]["packers"], ["UPX"])
        self.assertEqual(report["pe"]["high_entropy_sections"], ["UPX1"])
        self.assertEqual(report["pe"]["sections"][0]["name"], "UPX0")
        self.assertEqual(report["pe"]["sections"][1]["entropy"], 8.0)
        self.assertEqual(report["type"]["label"], "Исполняемый файл (PE32)")
        self.assertEqual(report["version"], version)
        self.assertEqual(report["signature"], signature)
        self.assertEqual(report["verdict"], "suspicious")
        self.assertEqual(report["detections"][0]["name"], "Упаковка или защита: UPX")
        self.assertEqual(report["detections"][0]["severity"], "medium")
        self.assertEqual(report["detections"][0]["rules"], ["heur:packer:upx"])
        text = filecheck.format_file_report(report)
        for needle in ("Упаковщики / защитники (по именам секций): UPX", "Секции с высокой энтропией (≥ 7,2): UPX1",
                       "UPX1", "Test Co", "Test App",
                       "Подпись действительна", "Test CA", "AB" * 20, "1.2.3.4", "1.2.0.0"):
            self.assertIn(needle, text)

    def test_pe64_dll_type_and_packer_detection(self):
        pe = _make_pe(_section(".text"), pe64=True, machine=0x8664, characteristics=0x2022)
        path = self._write("library.dll", pe)
        with mock.patch.object(peinfo, "get_version_info", return_value=None), \
                mock.patch.object(peinfo, "verify_signature", return_value={
                    "state": "unsigned", "label": "Файл не подписан", "trusted": False, "signer": "",
                    "issuer": "", "thumbprint": "", "not_before": "", "not_after": "",
                    "code": 0, "offline_revocation": True,
                }):
            report = filecheck.check_file(str(path))
        self.assertEqual(report["type"]["label"], "Библиотека DLL (PE32+)")
        self.assertTrue(report["type"]["is_pe"])
        self.assertTrue(report["pe"]["is_64"])
        self.assertEqual(report["pe"]["machine_label"], "x64 (64-бит)")
        self.assertEqual(report["pe"]["packers"], [])
        self.assertEqual(report["pe"]["high_entropy_sections"], [])
        self.assertEqual(report["signature"]["state"], "unsigned")

    def test_non_pe_executable_still_gets_version_and_signature_check(self):
        path = self._write("script.exe", b"just text, not a real PE file")
        with mock.patch.object(peinfo, "get_version_info", return_value=None) as ver_mock, \
                mock.patch.object(peinfo, "verify_signature", return_value=None) as sig_mock:
            report = filecheck.check_file(str(path))
        ver_mock.assert_called_once()
        sig_mock.assert_called_once()
        self.assertIsNone(report["pe"])
        self.assertIsNone(report["version"])
        self.assertIsNone(report["signature"])
        text = filecheck.format_file_report(report)
        self.assertIn("Проверка подписи недоступна или не выполнялась.", text)

    def test_non_executable_skips_version_and_signature_calls(self):
        path = self._write("notes.txt", b"hello")
        with mock.patch.object(peinfo, "get_version_info") as ver_mock, \
                mock.patch.object(peinfo, "verify_signature") as sig_mock:
            report = filecheck.check_file(str(path))
        ver_mock.assert_not_called()
        sig_mock.assert_not_called()
        self.assertIsNone(report["version"])
        self.assertIsNone(report["signature"])
        text = filecheck.format_file_report(report)
        self.assertIn("Не проверялась", text)
        self.assertIn("встроенная подпись не применяется", text)

    def test_version_and_signature_failures_are_swallowed(self):
        path = self._write("broken.exe", b"MZ" + b"\x00" * 0x80)
        with mock.patch.object(peinfo, "get_version_info", side_effect=RuntimeError("no version")), \
                mock.patch.object(peinfo, "verify_signature", side_effect=OSError("no trust")):
            report = filecheck.check_file(str(path))
        self.assertEqual(report["verdict"], "clean")
        self.assertIsNone(report["version"])
        self.assertIsNone(report["signature"])
        self.assertEqual(report["type"]["magic"], "MZ")

    def test_pe_read_error_is_swallowed(self):
        path = self._write("broken.exe", b"MZ" + b"\x00" * 0x80)
        with mock.patch.object(peinfo, "parse_pe_extended", side_effect=OSError("disk")), \
                mock.patch.object(peinfo, "get_version_info", return_value=None), \
                mock.patch.object(peinfo, "verify_signature", return_value=None):
            report = filecheck.check_file(str(path))
        self.assertIsNone(report["pe"])
        self.assertEqual(report["type"]["magic"], "MZ")
        self.assertEqual(report["verdict"], "clean")

    def test_truncated_analysis_limits_and_notes(self):
        data = bytes(range(100))
        path = self._write("big.bin", data)
        with mock.patch.object(filecheck, "MAX_ANALYZE_BYTES", 16), \
                mock.patch.object(filecheck, "ENTROPY_SAMPLE_BYTES", 8):
            report = filecheck.check_file(str(path))
        self.assertTrue(report["truncated"])
        self.assertEqual(report["size"], 100)
        self.assertEqual(report["read_bytes"], 100)
        self.assertEqual(report["analyzed_bytes"], 16)
        self.assertEqual(report["hashes"]["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(report["entropy_bytes"], 8)
        self.assertEqual(report["strings"]["scan_bytes"], 16)
        self.assertTrue(any("Файл больше" in note and "хэши рассчитаны по всему файлу" in note
                            for note in report["notes"]))
        self.assertTrue(any("Энтропия оценена по первым" in note for note in report["notes"]))
        text = filecheck.format_file_report(report)
        self.assertIn("файл больше лимита анализа", text)
        self.assertIn("Энтропия оценена по первым", text)

    def test_chunked_read_progress_and_completion(self):
        data = bytes(range(256)) * 12
        path = self._write("chunks.bin", data)
        events = []
        with mock.patch.object(scanner, "READ_CHUNK", 128), \
                mock.patch.object(filecheck, "PROGRESS_INTERVAL", 0.0):
            report = filecheck.check_file(str(path), progress=events.append)
        self.assertEqual(report["verdict"], "clean")
        self.assertEqual(report["read_bytes"], len(data))
        stages = [e["stage"] for e in events]
        self.assertEqual(stages[0], "Чтение и хэширование…")
        self.assertIn("Анализ сигнатур и эвристик…", stages)
        self.assertIn("Проверка цифровой подписи и ресурса версии…", stages)
        self.assertIn("Поиск строк, ссылок и ключей реестра…", stages)
        self.assertEqual(stages[-1], "Готово")
        self.assertTrue(all(e["phase"] == "file" and e["name"] == "chunks.bin" for e in events))
        self.assertEqual(events[-1]["file_percent"], 100.0)
        self.assertEqual(events[-1]["bytes_done"], len(data))
        self.assertEqual(events[-1]["bytes_total"], len(data))
        # Read progress is monotonically non-decreasing.
        percents = [e["file_percent"] for e in events]
        self.assertEqual(percents, sorted(percents))

    def test_emit_progress_false_disables_callbacks(self):
        path = self._write("quiet.txt", b"hello")
        events = []
        report = filecheck._check_file(str(path), progress=events.append, emit_progress=False)
        self.assertEqual(report["verdict"], "clean")
        self.assertEqual(events, [])

    def test_progress_callback_exception_is_safe(self):
        path = self._write("quiet.txt", b"hello")

        def broken(_snap):
            raise RuntimeError("ui gone")

        report = filecheck._check_file(str(path), progress=broken)
        self.assertEqual(report["verdict"], "clean")

    def test_cancel_mid_read(self):
        path = self._write("cancel.bin", bytes(range(256)) * 3)
        cancel = threading.Event()
        events = []

        def progress(snap):
            events.append(snap)
            if snap["stage"].startswith("Чтение") and snap.get("bytes_done", 0) > 0:
                cancel.set()

        with mock.patch.object(scanner, "READ_CHUNK", 64), \
                mock.patch.object(filecheck, "PROGRESS_INTERVAL", 0.0):
            report = filecheck.check_file(str(path), progress=progress, cancel=cancel)
        self.assertTrue(report["cancelled"])
        self.assertEqual(report["verdict"], "cancelled")
        self.assertEqual(report["verdict_ru"], "Проверка остановлена")
        self.assertEqual(report["hashes"], {"md5": "", "sha1": "", "sha256": ""})
        self.assertEqual(report["detections"], [])
        self.assertGreaterEqual(len(events), 2)
        # Cancelled single-file checks are not written to the journal.
        self.assertEqual(logger.read_actions(limit=5), [])
        text = filecheck.format_file_report(report)
        self.assertIn("Вердикт: ПРОВЕРКА ОСТАНОВЛЕНА", text)
        self.assertIn("Проверка была остановлена пользователем", text)

    def test_cancel_before_start(self):
        path = self._write("cancel.txt", b"hello")
        cancel = threading.Event()
        cancel.set()
        events = []
        report = filecheck.check_file(str(path), progress=events.append, cancel=cancel)
        self.assertTrue(report["cancelled"])
        self.assertEqual(report["verdict"], "cancelled")
        self.assertEqual(report["read_bytes"], 0)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["stage"], "Чтение и хэширование…")
        self.assertEqual(events[0]["bytes_done"], 0)
        self.assertEqual(report["hexdump"], [])

    def test_cancel_during_zip_analysis(self):
        path = self._write("archive.zip", _zip_bytes({"a.txt": b"hello", "b.txt": b"world"}))
        cancel = threading.Event()

        def progress(snap):
            if snap.get("stage") == "Анализ ZIP-архива…":
                cancel.set()

        report = filecheck.check_file(str(path), progress=progress, cancel=cancel)
        self.assertTrue(report["cancelled"])
        self.assertEqual(report["verdict"], "cancelled")

    def test_zip_analysis_failure_does_not_crash_file_check(self):
        path = self._write("archive.zip", _zip_bytes({"a.txt": b"hello"}))
        with mock.patch.object(filecheck, "_analyze_zip", side_effect=RuntimeError("unexpected zip failure")):
            report = filecheck.check_file(str(path))
        self.assertEqual(report["verdict"], "error")
        self.assertIn("Внутренняя ошибка анализа", report["error"])
        self.assertIn("unexpected zip failure", report["error"])

    def test_scan_exception_is_reported_as_error(self):
        path = self._write("file.txt", b"hello")
        with mock.patch.object(filecheck, "_scan_buffer", side_effect=ValueError("bad scan")):
            report = filecheck.check_file(str(path))
        self.assertEqual(report["verdict"], "error")
        self.assertEqual(report["verdict_ru"], "Не удалось проверить")
        self.assertIn("Внутренняя ошибка анализа: bad scan", report["error"])
        self.assertTrue(report["hashes"]["sha256"])

    def test_unreadable_file_returns_error_report(self):
        path = self._write("secret.txt", b"secret")
        real_open = open

        def fake_open(file, *args, **kwargs):
            if os.path.normcase(os.path.abspath(str(file))) == os.path.normcase(str(path.resolve())):
                raise PermissionError("доступ запрещён")
            return real_open(file, *args, **kwargs)

        with mock.patch("builtins.open", side_effect=fake_open):
            report = filecheck.check_file(str(path))
        self.assertEqual(report["verdict"], "error")
        self.assertIn("Не удалось прочитать файл: доступ запрещён", report["error"])

    def test_journal_is_defensive(self):
        with mock.patch.object(filecheck, "log_action", side_effect=RuntimeError("journal broken")):
            filecheck._write_file_journal({"path": r"C:\x", "verdict_ru": "Чисто"})
            filecheck._write_folder_journal({"path": r"C:\x", "files_checked": 1, "files_total": 1, "files": []})
        # No exception escaped; a failed journal does not change the verdict.
        path = self._write("file.txt", b"hello")
        with mock.patch.object(filecheck, "log_action", side_effect=RuntimeError("journal broken")):
            report = filecheck.check_file(str(path))
        self.assertEqual(report["verdict"], "clean")

    def test_journal_details_include_detections_and_cap_at_five(self):
        detections = [
            {"name": f"Угроза {i}", "location": f"C:\\x\\f{i}.exe"} for i in range(7)
        ]
        filecheck._write_file_journal({
            "path": r"C:\x\f.exe", "verdict_ru": "Угроза", "size": 100, "duration": 1.25,
            "detections": detections, "cancelled": False, "error": None,
        })
        details = logger.read_actions(limit=1)[0]["details"]
        self.assertIn("вердикт: Угроза", details)
        self.assertIn("обнаружений: 7", details)
        self.assertIn(f"длительность: {1.25:.1f} с", details)
        self.assertIn("Угроза 0 — C:\\x\\f0.exe", details)
        self.assertIn("и ещё 2", details)
        self.assertNotIn("Угроза 5", details)
        filecheck._write_file_journal({
            "path": r"C:\x\f.exe", "verdict_ru": "Ошибка", "error": "диск недоступен",
            "cancelled": True, "detections": [],
        })
        details = logger.read_actions(limit=1)[0]["details"]
        self.assertIn("остановлено пользователем", details)
        self.assertIn("ошибка: диск недоступен", details)


# ---------------------------------------------------------------------------
# ZIP archives
# ---------------------------------------------------------------------------

class ZipCheckTests(FileCheckTestBase):
    def test_zip_report_with_nested_archive_threat_and_encrypted_entry(self):
        threat_payload = b"harmless bytes with custom hash signature 42"
        self._hash_rule(threat_payload, "test_hash_zip", "Тестовая угроза")
        inner = _zip_bytes({"tasksche.exe": threat_payload, "docs/readme.txt": b"hello"})
        outer = _zip_bytes({
            "empty/": b"",
            "notes/readme.txt": b"clean notes",
            "docs/report.pdf.exe": b"plain content",
            "secret.txt": b"secret",
            "inner.zip": inner,
        })
        outer = _mark_encrypted(outer, "secret.txt")
        path = self._write("sample.zip", outer)
        before = sorted(p.name for p in self.work.iterdir())
        report = filecheck.check_file(str(path))
        after = sorted(p.name for p in self.work.iterdir())
        self.assertEqual(before, after)  # nothing is extracted to disk
        self.assertEqual(report["verdict"], "threat")
        self.assertEqual(report["type"]["label"], "ZIP-архив")
        self.assertEqual(report["type"]["magic"], "PK (ZIP)")
        self.assertTrue(report["type"]["is_zip"])
        z = report["zip"]
        self.assertTrue(z["valid"])
        self.assertEqual(z["files"], 4)
        self.assertEqual(z["dirs"], 1)
        self.assertEqual(z["scanned"], 4)
        self.assertEqual(z["skipped"], 1)
        self.assertEqual(z["encrypted"], 1)
        self.assertEqual(z["errors"], 0)
        self.assertFalse(z["truncated"])
        self.assertEqual(z["nested_archives"], 1)
        self.assertEqual(z["threats"], 1)
        self.assertEqual(z["suspicious"], 1)
        self.assertEqual(len(z["detections"]), 2)
        by_name = {e["name"]: e for e in z["entries"]}
        self.assertEqual(by_name["notes/readme.txt"]["verdict"], "clean")
        self.assertEqual(by_name["notes/readme.txt"]["verdict_ru"], "Чисто")
        self.assertFalse(by_name["notes/readme.txt"]["nested"])
        self.assertEqual(by_name["notes/readme.txt"]["sha256"], hashlib.sha256(b"clean notes").hexdigest())
        self.assertEqual(by_name["docs/report.pdf.exe"]["verdict"], "suspicious")
        self.assertEqual(by_name["docs/report.pdf.exe"]["detections"][0]["rules"], ["heur:double_extension"])
        self.assertEqual(by_name["docs/report.pdf.exe"]["detections"][0]["location"],
                         f"{report['path']} → docs/report.pdf.exe")
        self.assertEqual(by_name["docs/report.pdf.exe"]["detections"][0]["entry"], "docs/report.pdf.exe")
        self.assertEqual(by_name["secret.txt"]["verdict"], "skipped")
        self.assertEqual(by_name["secret.txt"]["verdict_ru"], "Пропущено")
        self.assertTrue(by_name["secret.txt"]["encrypted"])
        self.assertIn("зашифрована", by_name["secret.txt"]["note"])
        self.assertEqual(by_name["inner.zip"]["verdict"], "threat")
        self.assertEqual(by_name["inner.zip"]["verdict_ru"], "Угроза")
        self.assertFalse(by_name["inner.zip"]["nested"])
        self.assertIn("Вложенный ZIP-архив", by_name["inner.zip"]["note"])
        nested_threat = by_name["inner.zip → tasksche.exe"]
        self.assertEqual(nested_threat["verdict"], "threat")
        self.assertTrue(nested_threat["nested"])
        self.assertEqual(nested_threat["matches"][0]["rule"], "test_hash_zip")
        self.assertIn("inner.zip → tasksche.exe", nested_threat["detections"][0]["location"])
        self.assertEqual(by_name["inner.zip → docs/readme.txt"]["verdict"], "clean")
        # Top-level detections: own + zip entries, sorted by severity.
        self.assertEqual([d["severity"] for d in report["detections"]], ["high", "medium"])
        self.assertEqual(report["detections"][0]["entry"], "inner.zip → tasksche.exe")
        notes = report["notes"]
        self.assertTrue(any("Внутри ZIP-архива обнаружений: 2" in n for n in notes))
        self.assertTrue(any("без распаковки на диск" in n for n in notes))
        text = filecheck.format_file_report(report)
        for needle in ("--- Содержимое ZIP-архива (без распаковки на диск) ---",
                       "Файлов в архиве: 4, папок: 1", "Проанализировано записей: 4, пропущено: 1",
                       "зашифровано: 1", "[Пропущено] secret.txt", "[Подозрительно] docs/report.pdf.exe",
                       "[Угроза] inner.zip → tasksche.exe", "[Угроза] inner.zip —",
                       "inner.zip → tasksche.exe (вложенный архив)",
                       "Примечание: Запись зашифрована"):
            self.assertIn(needle, text)

    def test_corrupt_top_level_zip(self):
        path = self._write("broken.zip", b"PK\x03\x04garbagegarbage")
        report = filecheck.check_file(str(path))
        self.assertEqual(report["verdict"], "clean")
        z = report["zip"]
        self.assertFalse(z["valid"])
        self.assertIn("Не удалось открыть архив", z["error"])
        self.assertEqual(z["entries"], [])
        self.assertTrue(any("ZIP-архив не открыт" in n for n in report["notes"]))
        text = filecheck.format_file_report(report)
        self.assertIn("Архив не удалось открыть", text)

    def test_zip_extension_with_plain_content_reports_unreadable_archive(self):
        path = self._write("not_really.zip", b"hello world, just text")
        report = filecheck.check_file(str(path))
        self.assertFalse(report["type"]["is_zip"])  # type is detected by magic bytes, not by extension
        self.assertFalse(report["zip"]["valid"])
        self.assertTrue(any("ZIP-архив не открыт" in n for n in report["notes"]))
        self.assertEqual(report["verdict"], "clean")

    def test_zip_analysis_can_be_disabled(self):
        path = self._write("archive.zip", _zip_bytes({"a.txt": b"hello"}))
        report = filecheck.check_file(str(path), zip_enabled=False)
        self.assertIsNone(report["zip"])
        self.assertEqual(report["notes"], [])
        self.assertTrue(report["type"]["is_zip"])
        text = filecheck.format_file_report(report)
        self.assertNotIn("--- Содержимое ZIP-архива", text)

    def test_large_zip_containers_detect_office_and_jar(self):
        docx = self._write("doc.docx", _zip_bytes({"word/document.xml": b"<w:document/>"}))
        report = filecheck.check_file(str(docx))
        self.assertEqual(report["type"]["label"], "Документ Microsoft Office (ZIP-контейнер)")
        self.assertEqual(report["zip"]["files"], 1)
        self.assertEqual(report["zip"]["scanned"], 1)
        jar = self._write("app.jar", _zip_bytes({"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0"}))
        report = filecheck.check_file(str(jar))
        self.assertEqual(report["type"]["label"], "Архив Java (JAR)")
        self.assertEqual(report["zip"]["scanned"], 1)

    def test_nested_corrupt_zip_entry(self):
        path = self._write("outer.zip", _zip_bytes({"badinner.zip": b"not a zip at all"}))
        report = filecheck.check_file(str(path))
        z = report["zip"]
        self.assertTrue(z["valid"])
        self.assertEqual(z["nested_archives"], 1)
        self.assertEqual(z["errors"], 1)
        self.assertEqual(z["skipped"], 1)
        self.assertEqual(z["scanned"], 0)
        entry = z["entries"][0]
        self.assertEqual(entry["name"], "badinner.zip")
        self.assertEqual(entry["verdict"], "skipped")
        self.assertEqual(entry["verdict_ru"], "Ошибка")
        self.assertIn("Повреждённый вложенный ZIP-архив", entry["note"])
        self.assertEqual(report["verdict"], "clean")

    def test_nested_clean_and_suspicious_archive_verdicts(self):
        inner_clean = _zip_bytes({"ok.txt": b"clean"})
        inner_susp = _zip_bytes({"report.pdf.exe": b"plain"})
        path = self._write("outer.zip", _zip_bytes({"clean.zip": inner_clean, "susp.zip": inner_susp}))
        report = filecheck.check_file(str(path))
        by_name = {e["name"]: e for e in report["zip"]["entries"]}
        self.assertEqual(by_name["clean.zip"]["verdict"], "clean")
        self.assertEqual(by_name["susp.zip"]["verdict"], "suspicious")
        self.assertEqual(by_name["susp.zip → report.pdf.exe"]["verdict"], "suspicious")
        self.assertEqual(report["zip"]["suspicious"], 1)
        self.assertEqual(report["zip"]["threats"], 0)
        self.assertEqual(report["verdict"], "suspicious")

    def test_nested_depth_limit(self):
        l3 = _zip_bytes({"x.txt": b"deep"})
        l2 = _zip_bytes({"l3.zip": l3})
        l1 = _zip_bytes({"l2.zip": l2})
        path = self._write("depth.zip", _zip_bytes({"l1.zip": l1}))
        report = filecheck.check_file(str(path))
        z = report["zip"]
        self.assertTrue(z["valid"])
        self.assertEqual(z["nested_archives"], 2)
        names = [e["name"] for e in z["entries"]]
        self.assertIn("l1.zip → l2.zip → l3.zip", names)
        deepest = next(e for e in z["entries"] if e["name"] == "l1.zip → l2.zip → l3.zip")
        self.assertEqual(deepest["verdict"], "skipped")
        self.assertIn("Превышена глубина вложенности архивов", deepest["note"])
        self.assertEqual(z["skipped"], 1)
        self.assertNotIn("l1.zip → l2.zip → l3.zip → x.txt", names)

    def test_zip_entry_size_limit(self):
        path = self._write("size.zip", _zip_bytes({"a.txt": b"aaaa", "b.txt": b"b"}))
        with mock.patch.object(filecheck, "ZIP_MAX_ENTRY_BYTES", 2):
            report = filecheck.check_file(str(path))
        z = report["zip"]
        by_name = {e["name"]: e for e in z["entries"]}
        self.assertEqual(by_name["a.txt"]["verdict"], "skipped")
        self.assertIn("Размер записи больше лимита", by_name["a.txt"]["note"])
        self.assertEqual(by_name["b.txt"]["verdict"], "clean")
        self.assertEqual(z["scanned"], 1)
        self.assertEqual(z["skipped"], 1)
        self.assertEqual(z["errors"], 0)

    def test_zip_detail_entries_limit(self):
        path = self._write("two.zip", _zip_bytes({"a.txt": b"aaa", "b.txt": b"bbb"}))
        with mock.patch.object(filecheck, "ZIP_MAX_DETAIL_ENTRIES", 1):
            report = filecheck.check_file(str(path))
        z = report["zip"]
        self.assertEqual(z["files"], 2)
        self.assertEqual(z["scanned"], 1)
        self.assertEqual(z["skipped"], 1)
        self.assertFalse(z["truncated"])
        self.assertEqual(z["entries"][0]["verdict"], "clean")
        self.assertEqual(z["entries"][1]["verdict"], "skipped")
        self.assertIn("Достигнут лимит объёма или числа анализируемых записей", z["entries"][1]["note"])

    def test_zip_entries_limit_truncates(self):
        path = self._write("entries.zip", _zip_bytes({"a.txt": b"a", "b.txt": b"b"}))
        with mock.patch.object(filecheck, "ZIP_MAX_ENTRIES", 1):
            report = filecheck.check_file(str(path))
        z = report["zip"]
        self.assertTrue(z["truncated"])
        self.assertEqual(z["scanned"], 1)
        self.assertEqual(z["skipped"], 1)
        self.assertTrue(any("слишком много записей" in n for n in report["notes"]))

    def test_zip_total_bytes_limit(self):
        data = _zip_bytes({"a.txt": b"aaaa", "b.txt": b"bb"})
        path = self._write("total.zip", data)
        with mock.patch.object(filecheck, "ZIP_MAX_TOTAL_BYTES", 3):
            report = filecheck.check_file(str(path))
        z = report["zip"]
        self.assertEqual(z["scanned"], 1)
        self.assertEqual(z["skipped"], 1)
        self.assertEqual(z["errors"], 1)
        by_name = {e["name"]: e for e in z["entries"]}
        self.assertIn("Не удалось прочитать запись", by_name["a.txt"]["note"])
        self.assertEqual(by_name["b.txt"]["verdict"], "clean")

    def test_corrupt_zip_entry_data(self):
        path = self._write("corrupt_entry.zip", _corrupt_first_entry(_zip_bytes({
            "a.txt": b"hello world " * 100, "b.txt": b"second",
        })))
        report = filecheck.check_file(str(path))
        z = report["zip"]
        self.assertTrue(z["valid"])
        self.assertEqual(z["errors"], 1)
        self.assertEqual(z["skipped"], 1)
        self.assertEqual(z["scanned"], 1)
        by_name = {e["name"]: e for e in z["entries"]}
        self.assertEqual(by_name["a.txt"]["verdict"], "skipped")
        self.assertIn("Не удалось прочитать запись", by_name["a.txt"]["note"])
        self.assertEqual(by_name["b.txt"]["verdict"], "clean")

    def test_zip_entry_metadata_and_ratio(self):
        path = self._write("ratio.zip", _zip_bytes({"zeros.bin": b"\x00" * 1000}))
        report = filecheck.check_file(str(path))
        entry = report["zip"]["entries"][0]
        self.assertEqual(entry["name"], "zeros.bin")
        self.assertEqual(entry["size"], 1000)
        self.assertGreater(entry["compressed_size"], 0)
        self.assertEqual(entry["ratio"], filecheck._zip_ratio(entry["compressed_size"], 1000))
        self.assertEqual(entry["ratio"], round(entry["compressed_size"] * 100.0 / 1000))
        text = filecheck.format_file_report(report)
        self.assertIn("сжатие ", text)


# ---------------------------------------------------------------------------
# Folder checks
# ---------------------------------------------------------------------------

class FolderCheckTests(FileCheckTestBase):
    def test_recursive_folder_checks_all_files_and_aggregates_verdict(self):
        threat_data = b"folder threat payload"
        self._hash_rule(threat_data, "folder_hash", "Папка: тестовая угроза")
        self._write("folder/a.txt", b"hello")
        self._write("folder/sub/report.pdf.exe", b"plain")
        self._write("folder/sub/bad.bin", threat_data)
        self._write("folder/sub/inner/notes.md", b"# clean")
        root = self.work / "folder"
        events = []
        result = filecheck.check_folder(str(root), progress=events.append)
        self.assertEqual(result["kind"], "folder")
        self.assertEqual(Path(result["path"]), root.resolve())
        self.assertEqual(result["name"], "folder")
        self.assertEqual(result["files_total"], 4)
        self.assertEqual(result["files_checked"], 4)
        self.assertEqual(result["threats"], 1)
        self.assertEqual(result["suspicious"], 1)
        self.assertEqual(result["clean"], 2)
        self.assertEqual(result["errors"], 0)
        self.assertEqual(result["dir_errors"], 0)
        self.assertFalse(result["cancelled"])
        self.assertFalse(result["truncated"])
        self.assertTrue(result["zip_enabled"])
        self.assertEqual(result["verdict"], "threat")
        self.assertEqual(result["verdict_ru"], "Угроза")
        self.assertEqual(result["bytes_total"], 5 + 5 + len(threat_data) + 7)
        names = [Path(rep["path"]).relative_to(root).as_posix() for rep in result["files"]]
        self.assertEqual(names, ["a.txt", "sub/bad.bin", "sub/inner/notes.md", "sub/report.pdf.exe"])
        self.assertEqual(len(result["detections"]), 2)
        self.assertEqual([d["severity"] for d in result["detections"]], ["high", "medium"])
        self.assertIn("bad.bin", result["detections"][0]["location"])
        # Progress: preparation, per-file updates (as folder snapshots) and the final done event.
        phases = [e["phase"] for e in events]
        self.assertEqual(phases[0], "folder")
        self.assertEqual(phases[-1], "done")
        self.assertTrue(all(p in ("folder", "done") for p in phases))
        self.assertEqual(events[0]["stage"], "Подготовка списка файлов…")
        self.assertEqual(events[0]["files_total"], 4)
        self.assertEqual(events[0]["files_checked"], 0)
        self.assertEqual(events[-1]["stage"], "Готово")
        self.assertEqual(events[-1]["percent"], 100.0)
        self.assertEqual(events[-1]["files_checked"], 4)
        self.assertEqual(events[-1]["files_total"], 4)
        folder_events = [e for e in events if e["phase"] == "folder" and e["stage"] not in
                         ("Подготовка списка файлов…", "Готово")]
        self.assertTrue(folder_events)
        for e in folder_events:
            self.assertIn("file_percent", e)  # per-file snapshot fields are preserved
            self.assertTrue(e["current"].startswith(str(root.resolve())))
            self.assertTrue(0 <= e["percent"] <= 100)
            self.assertTrue(0 <= e["files_checked"] <= 4)
        # Journal.
        entry = logger.read_actions(limit=1)[0]
        self.assertEqual(entry["action"], "Проверка файла")
        self.assertIn("(папка)", entry["details"])
        self.assertIn("файлов проверено: 4 из 4", entry["details"])
        self.assertIn("угроз: 1", entry["details"])
        self.assertIn("подозрений: 1", entry["details"])
        self.assertIn("найдено:", entry["details"])

    def test_clean_folder(self):
        self._write("clean/a.txt", b"hello")
        self._write("clean/b.txt", b"world")
        result = filecheck.check_folder(str(self.work / "clean"))
        self.assertEqual(result["verdict"], "clean")
        self.assertEqual(result["files_total"], 2)
        self.assertEqual(result["files_checked"], 2)
        self.assertEqual(result["clean"], 2)
        self.assertEqual(result["threats"], 0)
        self.assertEqual(result["suspicious"], 0)
        self.assertEqual(result["errors"], 0)
        self.assertEqual(result["detections"], [])
        self.assertEqual(result["notes"], [])
        self.assertEqual([rep["verdict"] for rep in result["files"]], ["clean", "clean"])

    def test_empty_folder(self):
        root = self.work / "empty"
        root.mkdir()
        events = []
        result = filecheck.check_folder(str(root), progress=events.append)
        self.assertEqual(result["verdict"], "clean")
        self.assertEqual(result["files_total"], 0)
        self.assertEqual(result["files_checked"], 0)
        self.assertEqual(result["clean"], 0)
        self.assertEqual(result["bytes_total"], 0)
        self.assertEqual(result["files"], [])
        self.assertEqual([e["phase"] for e in events], ["folder", "done"])
        self.assertEqual(events[-1]["percent"], 100.0)

    def test_folder_path_is_file_and_missing(self):
        file_path = self._write("file.txt", b"x")
        result = filecheck.check_folder(str(file_path))
        self.assertEqual(result["verdict"], "error")
        self.assertEqual(result["error"], "Путь не является папкой")
        self.assertEqual(result["verdict_ru"], "Не удалось проверить")
        missing = filecheck.check_folder(str(self.work / "missing_dir"))
        self.assertEqual(missing["verdict"], "error")
        self.assertEqual(missing["error"], "Путь не является папкой")

    def test_check_path_dispatches_file_and_folder(self):
        file_path = self._write("one.txt", b"hello")
        folder = self.work / "dir"
        folder.mkdir()
        self._write("dir/two.txt", b"world")
        self.assertEqual(filecheck.check_path(str(file_path))["kind"], "file")
        self.assertEqual(filecheck.check_path(str(folder))["kind"], "folder")

    def test_folder_max_files_limit(self):
        for i in range(4):
            self._write(f"many/{i}.txt", b"x")
        root = self.work / "many"
        with mock.patch.object(filecheck, "MAX_FOLDER_FILES", 2):
            result = filecheck.check_folder(str(root))
        self.assertTrue(result["truncated"])
        self.assertEqual(result["files_total"], 2)
        self.assertEqual(result["files_checked"], 2)
        self.assertEqual([rep["name"] for rep in result["files"]], ["0.txt", "1.txt"])
        self.assertTrue(any("В папке больше 2 файлов" in n for n in result["notes"]))
        text = filecheck.format_folder_report(result)
        self.assertIn("В папке больше 2 файлов", text)

    def test_folder_zip_enabled_flag_propagates(self):
        folder = self.work / "withzip"
        self._write("withzip/a.zip", _zip_bytes({"secret.txt": b"hello"}))
        self._write("withzip/b.zip", _zip_bytes({"other.txt": b"world"}))
        result = filecheck.check_folder(str(folder), zip_enabled=False)
        self.assertFalse(result["zip_enabled"])
        self.assertTrue(all(rep["zip"] is None for rep in result["files"]))
        result = filecheck.check_folder(str(folder), zip_enabled=True)
        self.assertTrue(result["zip_enabled"])
        self.assertTrue(all(rep["zip"]["scanned"] == 1 for rep in result["files"]))

    def test_folder_cancel_before_start(self):
        self._write("cancel/a.txt", b"hello")
        cancel = threading.Event()
        cancel.set()
        events = []
        result = filecheck.check_folder(str(self.work / "cancel"), progress=events.append, cancel=cancel)
        self.assertTrue(result["cancelled"])
        self.assertEqual(result["verdict"], "cancelled")
        self.assertEqual(result["files_total"], 0)
        self.assertEqual(result["files_checked"], 0)
        self.assertEqual(result["files"], [])
        self.assertEqual(events, [])
        self.assertTrue(any("остановлена пользователем" in n for n in result["notes"]))
        # Folder journal entries (even cancelled ones) contain the cancellation note.
        entry = logger.read_actions(limit=1)[0]
        self.assertIn("остановлено пользователем", entry["details"])

    def test_folder_cancel_after_first_file(self):
        for i in range(3):
            self._write(f"cancel3/{i}.txt", b"hello")
        cancel = threading.Event()
        events = []

        def progress(snap):
            events.append(snap)
            if snap.get("phase") == "folder" and snap.get("stage") == "Готово":
                cancel.set()

        result = filecheck.check_folder(str(self.work / "cancel3"), progress=progress, cancel=cancel)
        self.assertTrue(result["cancelled"])
        self.assertEqual(result["files_total"], 3)
        self.assertEqual(result["files_checked"], 1)
        self.assertEqual(result["clean"], 1)
        self.assertEqual(result["verdict"], "cancelled")
        self.assertEqual(len(result["files"]), 1)
        self.assertTrue(any("остановлена пользователем" in n for n in result["notes"]))
        self.assertEqual([e["phase"] for e in events][-1], "folder")  # no "done" event after cancellation
        text = filecheck.format_folder_report(result)
        self.assertIn("Вердикт: ПРОВЕРКА ОСТАНОВЛЕНА", text)
        self.assertIn("Проверка была остановлена пользователем", text)

    def test_unreadable_directory(self):
        self._write("locked/good.txt", b"hello")
        (self.work / "locked" / "secret").mkdir()
        root = self.work / "locked"
        bad_dir = os.path.normcase(str((root / "secret").resolve()))
        real_scandir = os.scandir

        def fake_scandir(path):
            if os.path.normcase(os.path.abspath(os.fspath(path))) == bad_dir:
                raise PermissionError("доступ запрещён")
            return real_scandir(path)

        with mock.patch.object(filecheck.os, "scandir", side_effect=fake_scandir):
            result = filecheck.check_folder(str(root))
        self.assertEqual(result["files_checked"], 1)
        self.assertEqual(result["clean"], 1)
        self.assertEqual(result["dir_errors"], 1)
        self.assertEqual(result["errors"], 1)
        self.assertEqual(result["verdict"], "clean")
        self.assertTrue(any("Не удалось открыть папок или прочитать записей: 1" in n for n in result["notes"]))
        entry = logger.read_actions(limit=1)[0]
        self.assertIn("ошибок: 1", entry["details"])

    def test_only_unreadable_directory_gives_error_verdict(self):
        root = self.work / "locked_only"
        (root / "secret").mkdir(parents=True)
        bad_dir = os.path.normcase(str((root / "secret").resolve()))
        real_scandir = os.scandir

        def fake_scandir(path):
            if os.path.normcase(os.path.abspath(os.fspath(path))) == bad_dir:
                raise PermissionError("доступ запрещён")
            return real_scandir(path)

        with mock.patch.object(filecheck.os, "scandir", side_effect=fake_scandir):
            result = filecheck.check_folder(str(root))
        self.assertEqual(result["files_checked"], 0)
        self.assertEqual(result["clean"], 0)
        self.assertEqual(result["errors"], 1)
        self.assertEqual(result["verdict"], "error")
        self.assertEqual(result["verdict_ru"], "Не удалось проверить")
        text = filecheck.format_folder_report(result)
        self.assertIn("Вердикт: НЕ УДАЛОСЬ ПРОВЕРИТЬ — ошибки доступа или чтения файлов", text)

    def test_unreadable_single_file_in_folder(self):
        root = self.work / "one_bad"
        bad = self._write("one_bad/secret.txt", b"secret")
        real_open = open
        bad_norm = os.path.normcase(str(bad.resolve()))

        def fake_open(file, *args, **kwargs):
            if os.path.normcase(os.path.abspath(str(file))) == bad_norm:
                raise PermissionError("доступ запрещён")
            return real_open(file, *args, **kwargs)

        with mock.patch("builtins.open", side_effect=fake_open):
            result = filecheck.check_folder(str(root))
        self.assertEqual(result["files_checked"], 1)
        self.assertEqual(result["errors"], 1)
        self.assertEqual(result["clean"], 0)
        self.assertEqual(result["verdict"], "error")
        self.assertEqual(result["files"][0]["verdict"], "error")
        self.assertIn("доступ запрещён", result["files"][0]["error"])
        text = filecheck.format_folder_report(result)
        self.assertIn("Файлы с обнаружениями и ошибками (1)", text)
        self.assertIn("ошибка:", text)

    def test_mixed_unreadable_and_clean_file(self):
        root = self.work / "mixed_bad"
        bad = self._write("mixed_bad/secret.txt", b"secret")
        self._write("mixed_bad/good.txt", b"hello")
        real_open = open
        bad_norm = os.path.normcase(str(bad.resolve()))

        def fake_open(file, *args, **kwargs):
            if os.path.normcase(os.path.abspath(str(file))) == bad_norm:
                raise PermissionError("доступ запрещён")
            return real_open(file, *args, **kwargs)

        with mock.patch("builtins.open", side_effect=fake_open):
            result = filecheck.check_folder(str(root))
        self.assertEqual(result["files_checked"], 2)
        self.assertEqual(result["errors"], 1)
        self.assertEqual(result["clean"], 1)
        self.assertEqual(result["verdict"], "clean")

    def test_collect_skips_reparse_points_symlinks_and_reports_stat_errors(self):
        root = self.work / "reparse"
        sub = root / "sub"
        sub.mkdir(parents=True)
        clean = str(root / "clean.txt")
        sub_file = str(sub / "inside.txt")
        reparse_file = str(root / "link.txt")
        reparse_dir = str(sub / "junction")
        broken = str(root / "broken.txt")

        def entry(path, name, mode, attrs=0, size=10, fail_stat=False):
            class _Entry:
                def __init__(self):
                    self.path = path
                    self.name = name

                def stat(self, follow_symlinks=False):
                    if fail_stat:
                        raise OSError("stat failed")
                    return types.SimpleNamespace(st_mode=mode, st_size=size, st_file_attributes=attrs)

            return _Entry()

        root_entries = [
            entry(clean, "clean.txt", stat.S_IFREG | 0o644),
            entry(reparse_file, "link.txt", stat.S_IFREG | 0o644, attrs=0x400),
            entry(str(sub), "sub", stat.S_IFDIR | 0o755, attrs=0),
            entry(broken, "broken.txt", stat.S_IFREG | 0o644, fail_stat=True),
            entry(str(root / "symlink.txt"), "symlink.txt", stat.S_IFLNK | 0o777),
        ]
        sub_entries = [
            entry(sub_file, "inside.txt", stat.S_IFREG | 0o644, size=7),
            entry(reparse_dir, "junction", stat.S_IFDIR | 0o755, attrs=0x400),
        ]

        class _Scandir:
            def __init__(self, items):
                self._items = iter(items)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def __iter__(self):
                return self._items

        def fake_scandir(path):
            norm = os.path.normcase(os.path.abspath(os.fspath(path)))
            if norm == os.path.normcase(str(root)):
                return _Scandir(root_entries)
            if norm == os.path.normcase(str(sub)):
                return _Scandir(sub_entries)
            raise FileNotFoundError(path)

        with mock.patch.object(filecheck.os, "scandir", side_effect=fake_scandir):
            files, dir_errors, truncated = filecheck._collect_folder_files(str(root), None)
        self.assertEqual([p for p, _s in files], [clean, sub_file])
        self.assertEqual(dir_errors, 1)
        self.assertFalse(truncated)

    def test_collect_folder_files_cancel_raises(self):
        root = self.work / "x"
        root.mkdir()
        cancel = threading.Event()
        cancel.set()
        with self.assertRaises(filecheck._Cancelled):
            filecheck._collect_folder_files(str(root), cancel)


# ---------------------------------------------------------------------------
# Report formatting / JSON
# ---------------------------------------------------------------------------

class FormattingTests(FileCheckTestBase):
    def _clean_report(self) -> dict:
        path = self._write("report.txt", b"Hello report!\n")
        return filecheck._check_file(str(path))

    def test_clean_file_report_text_sections(self):
        report = self._clean_report()
        text = filecheck.format_file_report(report)
        for needle in (
            "=== Отчёт о проверке файла ===", "Сформирован: ", f"Объект: {report['path']}",
            "Вердикт: ЧИСТО — совпадений со встроенной базой 2026.12.1 и эвристиками не найдено",
            "--- Обнаружения (0) ---", "Обнаружений не найдено.",
            "--- Файл ---", f"Полный путь: {report['path']}", "Размер: 14 байт",
            "Тип: Текстовый файл · расширение: .txt · магия: текст · MIME: text/plain · кодировка текста: UTF-8",
            "Атрибуты: ", "Энтропия: ", "бит/байт (весь файл)", "Проанализировано: 14 из 14 байт (полностью)",
            "--- Хэши ---", f"MD5:     {report['hashes']['md5']}", f"SHA-1:   {report['hashes']['sha1']}",
            f"SHA-256: {report['hashes']['sha256']}",
            "--- Цифровая подпись (Authenticode) ---", "Не проверялась:",
            "--- PE-заголовок ---", "Файл не является исполняемым файлом Windows (PE).",
            "--- Версия и метаданные ---", "Ресурс версии отсутствует.",
            "--- Первые байты (hex, до 256 байт) ---", "00000000  ",
            "--- Строки и индикаторы ---", "Извлечено строк: ",
            "Встроенная база сигнатур 2026.12.1 не обновляется из сети",
            "Проверка выполнялась в режиме «только чтение»",
        ):
            self.assertIn(needle, text)
        self.assertNotIn("--- Содержимое ZIP-архива", text)
        self.assertNotIn("VirusTotal", text)
        self.assertNotIn("--- Примечания ---", text)

    def test_empty_file_report_text(self):
        path = self._write("empty.txt", b"")
        report = filecheck._check_file(str(path))
        text = filecheck.format_file_report(report)
        self.assertIn("Файл пуст.", text)
        self.assertIn("Проанализировано: 0 из 0 байт (полностью)", text)
        self.assertIn("URL, IP-адреса, адреса эл. почты, ключи реестра и пути не найдены.", text)

    def test_error_and_cancelled_file_report_text(self):
        report = filecheck._check_file(str(self.work / "missing.txt"))
        text = filecheck.format_file_report(report)
        self.assertIn("Вердикт: НЕ УДАЛОСЬ ПРОВЕРИТЬ — ", text)
        self.assertIn("Ошибка: Не удалось получить сведения о файле", text)
        self.assertNotIn("--- Хэши ---", text)
        self.assertIn("Строки и индикаторы", text)
        cancel = threading.Event()
        cancel.set()
        path = self._write("c.txt", b"hello")
        report = filecheck._check_file(str(path), cancel=cancel)
        text = filecheck.format_file_report(report)
        self.assertIn("Вердикт: ПРОВЕРКА ОСТАНОВЛЕНА — результаты неполные", text)
        self.assertIn("Проверка была остановлена пользователем до завершения — отчёт неполный.", text)
        self.assertNotIn("--- Хэши ---", text)

    def test_suspicious_and_threat_report_text(self):
        path = self._write("report.pdf.exe", b"plain")
        report = filecheck._check_file(str(path))
        text = filecheck.format_file_report(report)
        self.assertIn("Вердикт: ПОДОЗРИТЕЛЬНО — сработало эвристик: 1", text)
        self.assertIn("--- Обнаружения (1) ---", text)
        self.assertIn("[Подозрение] Двойное расширение", text)
        self.assertIn("Категория: Эвристика имени · Правила: heur:double_extension", text)
        self.assertIn("• [Подозрение] heur:double_extension — Двойное расширение:", text)
        self.assertNotIn("Расположение:", text)
        data = b"report threat data"
        path2 = self._write("payload.bin", data)
        self._hash_rule(data, "report_hash", "Отчётная угроза")
        report = filecheck._check_file(str(path2))
        text = filecheck.format_file_report(report)
        self.assertIn("Вердикт: УГРОЗА — обнаружений с высокой опасностью: 1 (всего срабатываний: 1)", text)
        self.assertIn("[Угроза] Отчётная угроза", text)
        self.assertIn("report_hash", text)

    def test_vt_section_formatting(self):
        self.assertEqual(filecheck.format_vt_section(None), [])
        sha = "a" * 64
        vt = _vt_report(sha, malicious=1, suspicious=1, undetected=8, source="upload")
        vt["reputation"] = -5
        vt["votes"] = {"harmless": 2, "malicious": 7}
        vt["meaningful_name"] = "sample.bin"
        vt["type_description"] = "Win32 EXE"
        vt["size"] = 12345
        vt["times_submitted"] = 17
        vt["threat_label"] = "trojan.generic"
        vt["tags"] = ["pe", "signed"]
        vt["signature_info"] = {"verified": "Signed", "signers": "Test Co"}
        vt["detections"][0].update({"version": "1.0", "update": "20261222"})
        text = "\n".join(filecheck.format_vt_section(vt))
        for needle in (
            "--- VirusTotal (virustotal.com) ---", "Источник: файл загружен в VirusTotal и проанализирован",
            f"Отчёт на сайте: https://www.virustotal.com/gui/file/{sha}",
            "Обнаружений: 2 из 10 (вредоносных: 1, подозрительных: 1)",
            "Без обнаружений: 8", "тайм-аут: 0", "ошибки: 0", "Репутация: -5",
            "Голоса: за вредоносный — 7, за безопасный — 2", "Имя в базе: sample.bin",
            "Тип по версии VirusTotal: Win32 EXE", "Размер по версии VirusTotal: 12,06 КБ",
            "Файл отправляли на проверку: 17 раз", "Метка угрозы: trojan.generic",
            "Теги: pe, signed", "Первая отправка: 2026-12-20 10:00:00 UTC",
            "Последний анализ: 2026-12-22 10:00:00 UTC", "Сведения о подписи (VirusTotal):",
            "  verified: Signed", "Срабатывания антивирусов (2):",
            "[Вредоносное] EngineM0 1.0, базы 20261222: Trojan.Test0",
            "[Подозрительное] EngineS0 2.0, базы 20261221: Suspicious.Test0",
        ):
            self.assertIn(needle, text)
        lookup = _vt_report(sha, source="lookup")
        text = "\n".join(filecheck.format_vt_section(lookup))
        self.assertIn("Источник: поиск по SHA-256 (файл не передавался в VirusTotal)", text)
        self.assertIn("Обнаружений: 0 из 10", text)
        self.assertIn("Срабатывания антивирусов (0):\n  нет", text)
        not_found = {"found": False, "source": "lookup", "gui_url": f"https://www.virustotal.com/gui/file/{sha}"}
        text = "\n".join(filecheck.format_vt_section(not_found))
        self.assertIn("Файл отсутствует в базе VirusTotal.", text)
        other = {"found": True, "source": "other", "stats": {}, "engines_total": 0,
                 "votes": {}, "detections": [], "gui_url": ""}
        text = "\n".join(filecheck.format_vt_section(other))
        self.assertIn("Источник: other", text)

    def test_file_report_with_vt_section(self):
        report = self._clean_report()
        sha = report["hashes"]["sha256"]
        vt = _vt_report(sha, malicious=1)
        text = filecheck.format_file_report(report, vt=vt)
        self.assertIn("--- VirusTotal (virustotal.com) ---", text)
        self.assertIn("EngineM0", text)
        self.assertIn("Источник: поиск по SHA-256", text)

    def test_format_pe_branches(self):
        lines = filecheck._format_pe(None)
        self.assertEqual(lines[0], "--- PE-заголовок ---")
        self.assertIn("Файл не является исполняемым файлом Windows (PE).", lines[1])
        pe = {
            "machine_label": "x64 (64-бит)", "is_dll": True, "subsystem_label": "Windows GUI",
            "compile_time": "2026-12-22 10:00:00 UTC", "linker_version": "14.0", "entry_point": 0x1234,
            "image_base": 0x140000000, "size_of_image": 0x10000, "size_of_code": 0x2000,
            "size_of_headers": 0x400, "section_alignment": 0x1000, "file_alignment": 0x200,
            "checksum": 0xABCD, "os_version": "6.0", "image_version": "1.0", "subsystem_version": "6.0",
            "characteristics": ["EXECUTABLE_IMAGE", "DLL"], "dll_characteristics": ["HIGH_ENTROPY_VA"],
            "packers": ["UPX"], "high_entropy_sections": [".text"], "overlay_size": 128,
            "security_directory": (0x5000, 256), "has_resources": True, "has_relocations": True,
            "sections": [{
                "name": ".text", "virtual_address": 0x1000, "virtual_size": 0x2000,
                "raw_pointer": 0x400, "raw_size": 0x2000, "perms": "R-X", "entropy": 7.456,
                "kinds": ["Код"],
            }],
            "imports": [
                {"name": "KERNEL32.dll", "functions": ["CreateFileW", "ReadFile"], "functions_total": 2},
                {"name": "USER32.dll", "functions": ["MessageBoxW"], "functions_total": 30,
                 "truncated": True},
            ],
            "imports_truncated": True,
            "suspicious_imports": [
                {"dll": "KERNEL32.dll", "function": "VirtualAllocEx", "label": "инъекция в процесс"},
            ],
        }
        text = "\n".join(filecheck._format_pe(pe))
        for needle in (
            "Архитектура: x64 (64-бит)", "Тип образа: DLL", "Подсистема: Windows GUI",
            "Компиляция (метка времени PE): 2026-12-22 10:00:00 UTC", "Версия компоновщика: 14.0",
            "Точка входа: RVA 0x1234", "База образа: 0x140000000", "Контрольная сумма: 0x0000ABCD",
            "Версии: ОС 6.0, образ 1.0, подсистема 6.0",
            "Характеристики файла: EXECUTABLE_IMAGE, DLL", "Характеристики DLL: HIGH_ENTROPY_VA",
            "Упаковщики / защитники (по именам секций): UPX",
            "Секции с высокой энтропией (≥ 7,2): .text",
            "Данные после секций (overlay): 128 байт",
            "Каталог сертификатов в PE: есть (RVA 0x5000, размер 256 байт)",
            "ресурсы — есть, релокации — есть", "Разделы PE (1):",
            "0x00001000", "7,456", "Код",
            "Импортируемые библиотеки (2):", "KERNEL32.dll — функций: 2: CreateFileW, ReadFile",
            "USER32.dll — функций: 30: MessageBoxW, … (показаны первые 1 из 30)",
            "Подозрительные импорты (1):", "KERNEL32.dll!VirtualAllocEx — инъекция в процесс",
        ):
            self.assertIn(needle, text)
        minimal_pe = {
            "sections": [], "imports": [], "security_directory": (0, 0), "suspicious_imports": [],
            "characteristics": [], "dll_characteristics": [],
        }
        text = "\n".join(filecheck._format_pe(minimal_pe))
        self.assertIn("Упаковщики / защитники (по именам секций): не обнаружены", text)
        self.assertIn("Секции с высокой энтропией (≥ 7,2): нет", text)
        self.assertIn("Каталог сертификатов в PE: отсутствует", text)
        self.assertIn("Импорт не разобран или таблица импорта отсутствует.", text)
        self.assertIn("Подозрительные импорты (0):\n  не найдены", text)

    def test_format_signature_branches(self):
        text = "\n".join(filecheck._format_signature(None, ".exe"))
        self.assertIn("Проверка подписи недоступна или не выполнялась.", text)
        text = "\n".join(filecheck._format_signature(None, ".txt"))
        self.assertIn("Не проверялась", text)
        signature = {
            "label": "Подпись действительна", "signer": "Test Co", "issuer": "Test CA",
            "thumbprint": "AB" * 20, "not_before": "2026-01-01", "not_after": "2027-01-01", "code": 0,
        }
        text = "\n".join(filecheck._format_signature(signature, ".exe"))
        for needle in ("Статус: Подпись действительна", "Подписант: Test Co", "Издатель сертификата: Test CA",
                       f"Отпечаток сертификата (SHA-1): {'AB' * 20}",
                       "Срок действия сертификата: 2026-01-01 — 2027-01-01", "Код WinVerifyTrust: 0x00000000",
                       "проверка отзыва сертификата не выполнялась"):
            self.assertIn(needle, text)
        minimal = {"label": "", "code": None}
        text = "\n".join(filecheck._format_signature(minimal, ".dll"))
        self.assertIn("Статус: нет данных", text)
        self.assertNotIn("Код WinVerifyTrust", text)

    def test_format_version_branches(self):
        self.assertEqual(filecheck._format_version(None)[1], "Ресурс версии отсутствует.")
        version = {
            "fixed": {"file_version": "1.0.0.0", "product_version": "2.0.0.0", "file_flags": ["Debug", "Prerelease"],
                      "file_type": "Приложение", "file_subtype_label": "64-разрядная"},
            "strings": {"CompanyName": "Test Co", "ProductName": "App"},
        }
        text = "\n".join(filecheck._format_version(version))
        self.assertIn("Версия файла: 1.0.0.0 · версия продукта: 2.0.0.0", text)
        self.assertIn("Тип ресурса: Приложение (64-разрядная) · флаги: Debug, Prerelease", text)
        self.assertIn("  CompanyName: Test Co", text)
        self.assertIn("  ProductName: App", text)
        minimal = {"fixed": {"file_version": "", "product_version": ""}, "strings": {}}
        text = "\n".join(filecheck._format_version(minimal))
        self.assertIn("Версия файла:  · версия продукта:", text)

    def test_format_zip_branches(self):
        self.assertEqual(filecheck._format_zip(None), [])
        invalid = {"valid": False, "error": "File is not a zip file"}
        text = "\n".join(filecheck._format_zip(invalid))
        self.assertIn("Архив не удалось открыть: File is not a zip file", text)
        valid = {
            "valid": True, "files": 1, "dirs": 0, "total_size": 10, "total_compressed": 8,
            "scanned": 1, "skipped": 0, "encrypted": 0, "errors": 0, "threats": 0, "suspicious": 0,
            "entries": [{
                "name": "a.txt", "verdict_ru": "Чисто", "size": 10, "compressed_size": 8, "ratio": 80,
                "nested": False, "sha256": "a" * 64, "note": "", "detections": [],
            }],
        }
        text = "\n".join(filecheck._format_zip(valid))
        self.assertIn("[Чисто] a.txt — 10 байт, сжато 8 байт, сжатие 80%", text)
        self.assertIn(f"SHA-256: {'a' * 64}", text)
        empty = dict(valid, entries=[])
        self.assertIn("Записей для отображения нет.", "\n".join(filecheck._format_zip(empty)))
        with_det = dict(valid, entries=[{
            "name": "bad.exe", "verdict_ru": "Угроза", "size": 10, "compressed_size": 10, "ratio": None,
            "nested": True, "sha256": "", "note": "Вложенный",
            "detections": [{"name": "Угроза", "reason": "Причина", "rules": ["r1", "r2"]}],
        }])
        text = "\n".join(filecheck._format_zip(with_det))
        self.assertIn("[Угроза] bad.exe (вложенный архив) — 10 байт, сжато 10 байт", text)
        self.assertIn("Примечание: Вложенный", text)
        self.assertIn("Обнаружение: Угроза — Причина", text)
        self.assertIn("Правила: r1, r2", text)

    def test_format_hexdump_and_strings(self):
        self.assertEqual(filecheck._format_hexdump([])[1], "Файл пуст.")
        text = "\n".join(filecheck._format_strings(None))
        self.assertIn("Извлечено строк: 0", text)
        self.assertIn("Подозрительные строки (0):\n  не найдены", text)
        self.assertIn("URL, IP-адреса, адреса эл. почты, ключи реестра и пути не найдены.", text)
        strings = {
            "extracted_total": 3, "scan_bytes": 2048, "truncated": True,
            "suspicious": ["cmd  [PowerShell]"], "urls": ["http://example.com"], "ips": ["1.2.3.4"],
            "emails": ["a@b.co"], "registry": ["HKCU\\Software\\X"], "paths": ["C:\\x\\y.txt"],
        }
        text = "\n".join(filecheck._format_strings(strings))
        for needle in ("Извлечено строк: 3; просканировано байт: 2 048 (просканирована только начальная часть файла)",
                       "• cmd  [PowerShell]", "URL (1):\n  • http://example.com", "IP-адреса (1):\n  • 1.2.3.4",
                       "Адреса эл. почты (1):", "Ключи реестра (1):", "Пути (1):"):
            self.assertIn(needle, text)

    def test_folder_report_text(self):
        threat_data = b"folder report threat"
        self._hash_rule(threat_data, "fmt_hash", "Форматная угроза")
        self._write("fmt/a.txt", b"hello")
        self._write("fmt/sub/report.pdf.exe", b"plain")
        self._write("fmt/sub/bad.bin", threat_data)
        self._write("fmt/arch.zip", _zip_bytes({"inside.txt": b"clean"}))
        folder = self.work / "fmt"
        result = filecheck.check_folder(str(folder))
        result["notes"].append("Тестовое примечание.")
        text = filecheck.format_folder_report(result)
        for needle in (
            "=== Отчёт о проверке папки ===", f"Папка: {result['path']}",
            "Вердикт: УГРОЗА — обнаружений с высокой опасностью: 1 (всего срабатываний: 2)",
            "Файлов найдено: 4, проверено: 4 · угроз: 1 · подозрительных: 1 · чистых: 2 · ошибок: 0",
            "Суммарный размер проверенных файлов: ", "Длительность: ",
            "--- Обнаружения (2) ---", "--- Файлы с обнаружениями и ошибками (2) ---",
            "--- Все проверенные файлы (4) ---", "Обнаружения: Форматная угроза",
            "Обнаружения: Двойное расширение", "--- Примечания ---", "• Тестовое примечание.",
            "не заменяет полноценный антивирус",
        ):
            self.assertIn(needle, text)
        self.assertIn("a.txt", text)
        self.assertIn("bad.bin", text)
        self.assertIn("report.pdf.exe", text)
        self.assertNotIn("→", text)  # detections are outside archives here
        # VT can be appended to a folder report too.
        vt = _vt_report("c" * 64)
        text = filecheck.format_folder_report(result, vt=vt)
        self.assertIn("--- VirusTotal (virustotal.com) ---", text)
        # Empty folder report.
        empty = self.work / "emptyfmt"
        empty.mkdir()
        empty_result = filecheck.check_folder(str(empty))
        text = filecheck.format_folder_report(empty_result)
        self.assertIn("Обнаружений не найдено.", text)
        self.assertIn("Файлы с обнаружениями отсутствуют.", text)
        self.assertIn("--- Все проверенные файлы (0) ---", text)
        # format_file_report delegates folders; format_report dispatches both.
        self.assertEqual(filecheck.format_file_report(empty_result), text)
        self.assertEqual(filecheck.format_report(empty_result), text)
        file_path = self._write("one.txt", b"hello")
        file_report = filecheck._check_file(str(file_path))
        self.assertEqual(filecheck.format_report(file_report), filecheck.format_file_report(file_report))

    def test_folder_report_with_error_and_cancelled(self):
        result = filecheck.check_folder(str(self.work / "missing_folder"))
        text = filecheck.format_folder_report(result)
        self.assertIn("Вердикт: НЕ УДАЛОСЬ ПРОВЕРИТЬ — Путь не является папкой", text)
        cancel = threading.Event()
        cancel.set()
        folder = self.work / "cancel_fmt"
        folder.mkdir()
        result = filecheck.check_folder(str(folder), cancel=cancel)
        text = filecheck.format_folder_report(result)
        self.assertIn("Вердикт: ПРОВЕРКА ОСТАНОВЛЕНА — результаты неполные", text)
        self.assertIn("Проверка была остановлена пользователем до завершения — отчёт неполный.", text)
        self.assertIn("• Проверка остановлена пользователем — результаты неполные.", text)

    def test_report_to_json(self):
        report = self._clean_report()
        sha = report["hashes"]["sha256"]
        vt = _vt_report(sha, malicious=1)
        plain = json.loads(filecheck.report_to_json(report))
        self.assertEqual(plain["kind"], "file")
        self.assertEqual(plain["hashes"]["sha256"], sha)
        self.assertNotIn("virustotal", plain)
        with_vt = json.loads(filecheck.report_to_json(report, vt=vt))
        self.assertEqual(with_vt["virustotal"]["stats"]["malicious"], 1)
        self.assertNotIn("virustotal", report)  # the original report is not mutated
        folder = self.work / "json_dir"
        self._write("json_dir/a.txt", b"hello")
        folder_result = filecheck.check_folder(str(folder))
        parsed = json.loads(filecheck.report_to_json(folder_result))
        self.assertEqual(parsed["kind"], "folder")
        self.assertEqual(parsed["files_checked"], 1)
        parsed = json.loads(filecheck.report_to_json(folder_result, vt=vt))
        self.assertEqual(parsed["virustotal"]["source"], "lookup")
        # Ensure non-ASCII text is preserved as real Unicode (not \uXXXX escapes).
        self.assertIn("Чисто", filecheck.report_to_json(report))
