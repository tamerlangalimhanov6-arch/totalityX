"""Deep offline check of a single file or a folder (VirusTotal-style report).

The check is strictly read-only.  For every file it collects:

* MD5 / SHA-1 / SHA-256 hashes, size, timestamps and attributes;
* file type guessed from the extension and magic bytes (PE, ZIP, PDF, OLE, ...);
* all detections of the built-in offline engine (:mod:`totalityx.core.scanner`)
  with human-readable reasons, including entries inside ZIP archives (which are
  inspected in memory and never extracted to disk);
* detailed PE information: headers, sections with entropy and permissions,
  imports, suspicious imports, packer markers, overlay, compile timestamp;
* Windows version resource (company, product, file description, versions);
* Authenticode digital signature (WinVerifyTrust + signer certificate);
* overall entropy, first bytes as a hex dump and extracted suspicious strings
  (URLs, IP addresses, e-mail, registry keys, paths, keywords).

The public entry points are :func:`check_file`, :func:`check_folder` and
:func:`check_path`; :func:`format_file_report` / :func:`format_folder_report`
render human-readable Russian text reports.
"""
from __future__ import annotations

import collections
import hashlib
import io
import json
import math
import os
import re
import stat
import threading
import time
import zipfile
import zlib
from datetime import datetime, timezone

from . import peinfo, scanner
from . import signatures as sig
from .logger import get_logger, log_action

log = get_logger("filecheck")

KIND_FILE = "file"
KIND_FOLDER = "folder"

VERDICT_LABELS = {
    "clean": "Чисто",
    "suspicious": "Подозрительно",
    "threat": "Угроза",
    "error": "Не удалось проверить",
    "cancelled": "Проверка остановлена",
    "skipped": "Пропущено",
}
VERDICT_RANK = {"threat": 0, "suspicious": 1, "error": 2, "cancelled": 3, "clean": 4, "skipped": 5}

# Safety limits: a deep check must never hang on a huge file, a folder with
# millions of entries or a zip bomb.
MAX_ANALYZE_BYTES = 128 * 1024 * 1024
ENTROPY_SAMPLE_BYTES = 16 * 1024 * 1024
MAX_STRING_SCAN_BYTES = 8 * 1024 * 1024
MAX_STRINGS_EXTRACT = 80000
MAX_STRINGS_PER_CATEGORY = 25
MAX_SUSPICIOUS_STRINGS = 40
HEXDUMP_BYTES = 256
MAX_FOLDER_FILES = 2000
ZIP_MAX_ENTRIES = 5000
ZIP_MAX_DETAIL_ENTRIES = 1500
ZIP_MAX_ENTRY_BYTES = 32 * 1024 * 1024
ZIP_MAX_TOTAL_BYTES = 128 * 1024 * 1024
ZIP_MAX_DEPTH = 2
PROGRESS_INTERVAL = 0.1

ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
AUTHENTICODE_EXTENSIONS = frozenset({
    ".exe", ".dll", ".sys", ".drv", ".ocx", ".scr", ".cpl", ".msi", ".msp", ".mst",
    ".cab", ".cat", ".ps1", ".psm1", ".psd1", ".vbs", ".js", ".wsf", ".hta", ".bat",
    ".cmd", ".application", ".appx", ".msix",
})
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_CATEGORY_PRIORITY = scanner._CATEGORY_PRIORITY

FILE_ATTRIBUTES = (
    (0x1, "Только чтение"),
    (0x2, "Скрытый"),
    (0x4, "Системный"),
    (0x20, "Архивный"),
    (0x40, "Индексируемый"),
    (0x80, "Не для индексации"),
    (0x200, "Разреженный"),
    (0x400, "Точка повторной обработки"),
    (0x800, "Сжатый"),
    (0x1000, "Автономный"),
    (0x2000, "Не выгружаемый"),
    (0x4000, "Зашифрованный"),
)

SCRIPT_LABELS = {
    ".ps1": "Сценарий PowerShell",
    ".psm1": "Модуль PowerShell",
    ".psd1": "Файл данных PowerShell",
    ".bat": "Командный сценарий Windows",
    ".cmd": "Командный сценарий Windows",
    ".vbs": "Сценарий VBScript",
    ".vbe": "Зашифрованный сценарий VBScript",
    ".js": "Сценарий JScript / JavaScript",
    ".jse": "Зашифрованный сценарий JScript",
    ".wsf": "Сценарий Windows Script File",
    ".wsh": "Файл настроек Windows Script Host",
    ".hta": "HTML-приложение (HTA)",
    ".lnk": "Ярлык Windows",
    ".reg": "Файл реестра Windows",
    ".url": "Ярлык Интернета",
    ".msi": "Установочный пакет Windows Installer",
    ".msp": "Патч Windows Installer",
    ".sys": "Драйвер Windows",
    ".drv": "Драйвер Windows",
    ".chm": "Справка HTML (CHM)",
}

OFFICE_ZIP_EXTENSIONS = frozenset({
    ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm",
    ".ppsm", ".ppam", ".xlam", ".xlsb",
})

# --- suspicious string keywords (informational, they do not change the verdict) ---
_SUSPICIOUS_STRING_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PowerShell", re.compile(
        r"powershell(?:\.exe)?\b|pwsh(?:\.exe)?\b|invoke-expression|\biex\b|invoke-webrequest|"
        r"downloadstring|downloadfile|frombase64string|-encodedcommand|-encoded\b|"
        r"executionpolicy\s+(?:bypass|unrestricted)|-ep\s+bypass", re.IGNORECASE)),
    ("Загрузка из сети", re.compile(
        r"urldownloadtofile|urldownloadtocachefile|winhttprequest|msxml2\.xmlhttp|internetopenurl|"
        r"start-bitstransfer|certutil[^\r\n]{0,60}-urlcache|bitsadmin|net\.webclient", re.IGNORECASE)),
    ("Учётные данные", re.compile(
        r"sekurlsa|lsadump|mimikatz|logonpasswords|lsa\s+secrets|credenumerate|cryptunprotectdata|"
        r"sam\\sam\b", re.IGNORECASE)),
    ("Теневые копии", re.compile(
        r"vssadmin[^\r\n]{0,80}delete\s+shadows|wmic\s+shadowcopy\s+delete|"
        r"wbadmin[^\r\n]{0,80}delete\s+catalog|recoveryenabled\s+no", re.IGNORECASE)),
    ("Отключение защиты", re.compile(
        r"disablerealtimemonitoring|disableantispyware|set-mppreference|"
        r"netsh[^\r\n]{0,60}advfirewall\s+set|amsi(?:scanbuffer|initfailed|utils|_bypass)?\b", re.IGNORECASE)),
    ("Инъекция в процесс", re.compile(
        r"virtualallocex|virtualprotectex|writeprocessmemory|readprocessmemory|createremotethread|"
        r"ntunmapviewofsection|queueuserapc", re.IGNORECASE)),
    ("Кейлоггер", re.compile(
        r"getasynckeystate|getkeyboardstate|setwindowshookex|keybd_event", re.IGNORECASE)),
    ("Обфускация и выполнение кода", re.compile(
        r"frombase64string|base64_decode\s*\(|eval\s*\(|unescape\s*\(|charcodeat\s*\(|(?:\\x[0-9a-f]{2}){4,}",
        re.IGNORECASE)),
    ("Запуск процессов", re.compile(
        r"wscript\.shell|shell\.application|shellexecute(?:a|w|ex)?\b|winexec|createprocess(?:a|w)?\b|"
        r"start-process|mshta(?:\.exe)?\b|regsvr32(?:\.exe)?\b|rundll32(?:\.exe)?\b|"
        r"cmd(?:\.exe)?\s+/c\b|powershell(?:\.exe)?\s+-[a-z]", re.IGNORECASE)),
    ("Автозапуск", re.compile(
        r"currentversion\\run(?:once)?\b|winlogon\b|appinit_dlls|schtasks(?:\.exe)?\b|"
        r"\\start menu\\programs\\startup", re.IGNORECASE)),
    ("Шифрование", re.compile(
        r"cryptencrypt\b|cryptgenkey\b|cryptacquirecontext", re.IGNORECASE)),
    ("Удалённое управление", re.compile(
        r"\bnc\.exe\b|\bnetcat\b|\bncat\b|psexec|winrs|plink(?:\.exe)?\b", re.IGNORECASE)),
    ("Команды разведки", re.compile(
        r"net\s+(?:user|localgroup|group|share|view)\b|nltest\b|whoami\b|systeminfo\b|tasklist\b|qwinsta\b",
        re.IGNORECASE)),
)

_ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{6,}")
_UTF16_STR_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
_URL_RE = re.compile(r"https?://[^\s\"'<>\]\)}]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_REG_RE = re.compile(
    r"(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HKLM|HKCU|HKCR|HKU|HKCC)"
    r"(?:\\[^\s\"'<>|]{1,200})+", re.IGNORECASE)
_PATH_RE = re.compile(r"(?:[A-Za-z]:\\|%[A-Za-z_]+%\\|\\\\\?\\|\\\\)[^\s\"'<>|*?]{2,200}")
_IP_URL_RE = re.compile(r"https?://(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)", re.IGNORECASE)


class _Cancelled(Exception):
    """Internal: raised when the user stops a running check."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _spaced_int(value: int) -> str:
    return f"{int(value):,}".replace(",", " ")


def format_size(value: int) -> str:
    """Format a byte count for Russian reports, e.g. ``1,23 КБ (1 260 байт)``."""
    n = int(value or 0)
    if n < 1024:
        return f"{_spaced_int(n)} байт"
    val = float(n)
    for unit in ("КБ", "МБ", "ГБ", "ТБ"):
        val /= 1024.0
        if val < 1024.0 or unit == "ТБ":
            human = f"{val:.2f}".replace(".", ",") + f" {unit}"
            return f"{human} ({_spaced_int(n)} байт)"
    return f"{_spaced_int(n)} байт"  # pragma: no cover


def shannon_entropy_bytes(data: bytes) -> float:
    """Shannon entropy in bits per byte (0.0 for empty data)."""
    if not data:
        return 0.0
    counts = collections.Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values() if c)


def _now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _local_time(ts: float) -> str:
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return ""


def _check_cancel(cancel: threading.Event | None) -> None:
    if cancel is not None and cancel.is_set():
        raise _Cancelled()


def _emit(progress, payload: dict) -> None:
    if progress is None:
        return
    try:
        progress(payload)
    except Exception:  # noqa: BLE001 - a broken callback must not abort the check
        log.debug("filecheck: progress callback failed", exc_info=True)


def _hexdump(data: bytes, limit: int = HEXDUMP_BYTES) -> list[dict]:
    sample = data[:limit]
    rows: list[dict] = []
    for off in range(0, len(sample), 16):
        chunk = sample[off:off + 16]
        hex_part = " ".join(f"{b:02X}" for b in chunk[:8])
        if len(chunk) > 8:
            hex_part += "  " + " ".join(f"{b:02X}" for b in chunk[8:])
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        rows.append({"offset": off, "hex": hex_part, "ascii": text})
    return rows


# ---------------------------------------------------------------------------
# File type detection
# ---------------------------------------------------------------------------

def _is_probably_text(head: bytes) -> tuple[bool, str]:
    if not head:
        return True, ""
    if head.startswith(b"\xff\xfe"):
        return True, "UTF-16 LE"
    if head.startswith(b"\xfe\xff"):
        return True, "UTF-16 BE"
    if len(head) >= 4 and head[1:2] == b"\x00" and head[3:4] == b"\x00":
        return True, "UTF-16 LE"
    if b"\x00" in head:
        return False, ""
    sample = head[:16384]
    try:
        sample.decode("utf-8")
        return True, "UTF-8"
    except UnicodeDecodeError as exc:
        # A multi-byte character cut at the end of the sample is still UTF-8.
        if exc.start >= len(sample) - 4 and len(head) <= len(sample):
            try:
                sample[:exc.start].decode("utf-8")
                return True, "UTF-8"
            except UnicodeDecodeError:
                pass
    try:
        text = sample.decode("cp1251")
        printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
        if text and printable / len(text) >= 0.95:
            return True, "Windows-1251"
    except UnicodeDecodeError:
        pass
    printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    if sample and printable / len(sample) >= 0.95:
        return True, "ASCII"
    return False, ""


def _detect_type(head: bytes, name: str, pe: dict | None, size: int) -> dict:
    ext = os.path.splitext(name.lower())[1]
    info = {
        "ext": ext,
        "ext_label": ext if ext else "без расширения",
        "label": "Двоичный файл (тип не распознан)",
        "magic": "не распознан",
        "mime": "",
        "is_text": False,
        "encoding": "",
        "is_zip": False,
        "is_pe": False,
    }
    lh = head[:512]
    if pe is not None:
        bits = "PE32+" if pe.get("is_64") else "PE32"
        if pe.get("is_dll"):
            kind = "Библиотека DLL"
        elif ext in (".sys", ".drv"):
            kind = "Драйвер Windows"
        else:
            kind = "Исполняемый файл"
        info.update(
            label=f"{kind} ({bits})", magic=f"MZ / PE ({bits})",
            mime="application/vnd.microsoft.portable-executable", is_pe=True,
        )
    elif lh[:2] == b"MZ":
        info.update(label="MZ-программа (заголовок PE не найден или повреждён)", magic="MZ")
    elif lh[:4] in ZIP_MAGICS:
        if ext in OFFICE_ZIP_EXTENSIONS:
            label = "Документ Microsoft Office (ZIP-контейнер)"
        elif ext == ".jar":
            label = "Архив Java (JAR)"
        elif ext == ".apk":
            label = "Пакет Android (APK)"
        elif ext in (".odt", ".ods", ".odp"):
            label = "Документ OpenDocument (ZIP-контейнер)"
        elif ext in (".whl", ".egg"):
            label = "Пакет Python (ZIP-контейнер)"
        else:
            label = "ZIP-архив"
        info.update(label=label, magic="PK (ZIP)", mime="application/zip", is_zip=True)
    elif lh[:5] == b"%PDF-":
        info.update(label="PDF-документ", magic="%PDF-", mime="application/pdf")
    elif lh[:4] == b"\x7fELF":
        info.update(label="Исполняемый файл Linux/Unix (ELF)", magic="ELF", mime="application/x-elf")
    elif lh[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        info.update(label="Документ OLE (DOC / XLS / MSI и др.)", magic="OLE Compound File")
    elif lh[:6] == b"Rar!\x1a\x07":
        info.update(label="RAR-архив", magic="Rar!", mime="application/vnd.rar")
    elif lh[:6] == b"7z\xbc\xaf\x27\x1c":
        info.update(label="Архив 7-Zip", magic="7z", mime="application/x-7z-compressed")
    elif lh[:2] == b"\x1f\x8b":
        info.update(label="Сжатый файл GZIP", magic="1F 8B", mime="application/gzip")
    elif lh[:3] == b"BZh":
        info.update(label="Сжатый файл bzip2", magic="BZh", mime="application/x-bzip2")
    elif lh[:8] == b"\x89PNG\r\n\x1a\n":
        info.update(label="Изображение PNG", magic="PNG", mime="image/png")
    elif lh[:3] == b"\xff\xd8\xff":
        info.update(label="Изображение JPEG", magic="FF D8 FF", mime="image/jpeg")
    elif lh[:6] in (b"GIF87a", b"GIF89a"):
        info.update(label="Изображение GIF", magic="GIF", mime="image/gif")
    elif lh[:2] == b"BM":
        info.update(label="Изображение BMP", magic="BM", mime="image/bmp")
    elif lh[:4] == b"RIFF" and lh[8:12] == b"WAVE":
        info.update(label="Звук WAV", magic="RIFF/WAVE", mime="audio/wav")
    elif lh[:4] == b"RIFF" and lh[8:12] == b"AVI ":
        info.update(label="Видео AVI", magic="RIFF/AVI", mime="video/x-msvideo")
    elif lh[:4] == b"RIFF" and lh[8:12] == b"WEBP":
        info.update(label="Изображение WebP", magic="RIFF/WEBP", mime="image/webp")
    elif lh[:4] == b"\x00\x00\x01\x00":
        info.update(label="Значок Windows (ICO)", magic="00 00 01 00", mime="image/x-icon")
    elif lh[:3] == b"ID3" or lh[:2] in (b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"):
        info.update(label="Аудиофайл MP3", magic="MP3", mime="audio/mpeg")
    elif lh[4:8] == b"ftyp":
        info.update(label="Медиафайл ISO BMFF (MP4 / MOV и др.)", magic="ftyp")
    elif lh[:4] == b"OggS":
        info.update(label="Медиафайл Ogg", magic="OggS")
    elif lh[:4] == b"fLaC":
        info.update(label="Аудиофайл FLAC", magic="fLaC", mime="audio/flac")
    elif lh[:16] == b"SQLite format 3\x00":
        info.update(label="База данных SQLite", magic="SQLite format 3")
    elif ext == ".lnk" or (lh[:4] == b"L\x00\x00\x00" and lh[4:8] == b"\x01\x14\x02\x00"):
        info.update(label="Ярлык Windows (LNK)", magic="Shell Link")
    elif lh[:4] == b"REGX" or lh.startswith(b"REGEDIT4") or b"Windows Registry Editor" in lh[:64]:
        info.update(label="Файл реестра Windows (REG)", magic="REG", is_text=True)
    else:
        text_like, encoding = _is_probably_text(head)
        if size == 0:
            info.update(label="Пустой файл", magic="—", is_text=True)
        elif text_like:
            lowered = lh.lstrip()[:64].lower()
            if lowered.startswith(b"<?xml"):
                info.update(label="Документ XML", magic="XML", is_text=True, encoding=encoding, mime="application/xml")
            elif ext in (".html", ".htm", ".mht", ".mhtml") or lowered.startswith(b"<!doctype html") \
                    or lowered.startswith(b"<html"):
                info.update(label="Веб-страница HTML", magic="HTML", is_text=True, encoding=encoding, mime="text/html")
            elif ext == ".json":
                info.update(label="Документ JSON", magic="JSON", is_text=True, encoding=encoding, mime="application/json")
            else:
                info.update(label="Текстовый файл", magic="текст", is_text=True, encoding=encoding, mime="text/plain")
    # Script / container extensions give a more specific label for non-PE files.
    if not info["is_pe"] and ext in SCRIPT_LABELS and ext not in (".lnk", ".sys", ".drv", ".msi", ".msp", ".chm"):
        if not info["is_zip"]:
            info["label"] = SCRIPT_LABELS[ext]
    elif not info["is_pe"] and ext in (".msi", ".msp", ".sys", ".drv") and info["label"].startswith("Двоичный"):
        info["label"] = SCRIPT_LABELS[ext]
    return info


# ---------------------------------------------------------------------------
# Matches, aggregation, verdicts
# ---------------------------------------------------------------------------

def _scan_buffer(data: bytes, name: str, windows_dir: str | None, in_archive: bool = False) -> list[dict]:
    """Run the built-in offline engine over an in-memory buffer and return raw matches."""
    matches = scanner.analyze_bytes(data, name, windows_dir=windows_dir, in_archive=in_archive)
    return [dict(m) for m in matches]


def _ordered_matches(matches: list[dict]) -> list[dict]:
    return sorted(
        matches,
        key=lambda m: (scanner.SEVERITY_RANK.get(m.get("severity"), 9), _CATEGORY_PRIORITY.get(m.get("category"), 9)),
    )


def _aggregate(matches: list[dict], location: str, entry: str | None = None) -> dict | None:
    if not matches:
        return None
    ordered = _ordered_matches(matches)
    primary = ordered[0]
    names: list[str] = []
    reasons: list[str] = []
    rules: list[str] = []
    for m in ordered:
        if m["name"] not in names:
            names.append(m["name"])
        if m["reason"] not in reasons:
            reasons.append(m["reason"])
        if m["rule"] not in rules:
            rules.append(m["rule"])
    return {
        "severity": primary["severity"],
        "severity_ru": scanner.SEVERITY_LABELS.get(primary["severity"], primary["severity"]),
        "name": primary["name"],
        "names": names,
        "category": primary["category"],
        "reason": "; ".join(reasons),
        "rules": rules,
        "location": location,
        "entry": entry,
        "matches": ordered,
    }


def _verdict_from_detections(detections: list[dict]) -> str:
    severities = {d.get("severity") for d in detections}
    if "high" in severities:
        return "threat"
    if "medium" in severities:
        return "suspicious"
    return "clean"


def _empty_strings() -> dict:
    return {
        "urls": [], "ips": [], "emails": [], "registry": [], "paths": [], "suspicious": [],
        "extracted_total": 0, "scan_bytes": 0, "truncated": False,
    }


# ---------------------------------------------------------------------------
# Suspicious strings extraction
# ---------------------------------------------------------------------------

def _extract_strings(data: bytes) -> dict:
    result = _empty_strings()
    if not data:
        return result
    scan = data[:MAX_STRING_SCAN_BYTES]
    result["scan_bytes"] = len(scan)
    seen: dict[str, set[str]] = {key: set() for key in ("urls", "ips", "emails", "registry", "paths", "suspicious")}

    def add(key: str, value: str, limit: int) -> None:
        value = value.strip()
        if not value:
            return
        marker = value.lower()
        if marker in seen[key] or len(result[key]) >= limit:
            return
        seen[key].add(marker)
        result[key].append(value)

    extracted = 0
    truncated = False
    for regex, wide in ((_ASCII_STR_RE, False), (_UTF16_STR_RE, True)):
        for match in regex.finditer(scan):
            if extracted >= MAX_STRINGS_EXTRACT:
                truncated = True
                break
            raw = match.group(0)
            text = raw.decode("utf-16-le" if wide else "ascii", "ignore").strip()
            if len(text) < 6:
                continue
            if not wide and sum(ch.isalnum() for ch in text) < 2:
                continue
            extracted += 1
            for url in _URL_RE.findall(text):
                url = url.rstrip(".,;:!?)]}>\"'")
                if len(url) > 300:
                    url = url[:297] + "…"
                add("urls", url, MAX_STRINGS_PER_CATEGORY)
                if _IP_URL_RE.match(url):
                    add("suspicious", f"{url[:220]}  [URL с IP-адресом]", MAX_SUSPICIOUS_STRINGS)
            for ip in _IPV4_RE.findall(text):
                if ip in ("0.0.0.0", "255.255.255.255"):
                    continue
                add("ips", ip, MAX_STRINGS_PER_CATEGORY)
            for email in _EMAIL_RE.findall(text):
                add("emails", email[:120], MAX_STRINGS_PER_CATEGORY)
            for key in _REG_RE.findall(text):
                add("registry", key[:220], MAX_STRINGS_PER_CATEGORY)
            for path in _PATH_RE.findall(text):
                if len(path) >= 4:
                    add("paths", path[:220], MAX_STRINGS_PER_CATEGORY)
            clipped = text[:220] + ("…" if len(text) > 220 else "")
            for tag, rule in _SUSPICIOUS_STRING_RULES:
                if rule.search(text):
                    add("suspicious", f"{clipped}  [{tag}]", MAX_SUSPICIOUS_STRINGS)
                    break
        if truncated:
            break
    result["extracted_total"] = extracted
    result["truncated"] = truncated or len(data) > MAX_STRING_SCAN_BYTES
    return result


# ---------------------------------------------------------------------------
# ZIP archives (in memory, never extracted to disk)
# ---------------------------------------------------------------------------

def _read_zip_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo, budget: dict,
                    cancel: threading.Event | None) -> bytes | None:
    max_read = min(ZIP_MAX_ENTRY_BYTES, budget["bytes_left"])
    if info.file_size > ZIP_MAX_ENTRY_BYTES or info.file_size > budget["bytes_left"] or max_read <= 0:
        return None
    chunks: list[bytes] = []
    total = 0
    try:
        with zf.open(info, "r") as fh:
            while True:
                _check_cancel(cancel)
                chunk = fh.read(min(scanner.READ_CHUNK, max_read - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_read:
                    return None
                chunks.append(chunk)
    except _Cancelled:
        raise
    except (RuntimeError, NotImplementedError, zipfile.BadZipFile, zipfile.LargeZipFile, OSError,
            EOFError, ValueError, zlib.error):
        return None
    budget["bytes_left"] -= total
    return b"".join(chunks)


def _zip_ratio(compressed: int, size: int) -> int | None:
    if not size or size < 0:
        return None
    return int(round(compressed * 100.0 / size))


def _collect_zip(zf: zipfile.ZipFile, result: dict, prefix: str, depth: int, budget: dict,
                 windows_dir: str | None, cancel: threading.Event | None, top_path: str) -> None:
    try:
        infos = zf.infolist()
    except Exception as exc:  # noqa: BLE001 - defensive
        result["errors"] += 1
        log.debug("filecheck: cannot list zip %s: %s", top_path, exc)
        return
    for info in infos:
        _check_cancel(cancel)
        raw_name = info.filename.replace("\\", "/")
        if info.is_dir():
            if depth == 0:
                result["dirs"] += 1
            continue
        if depth == 0:
            result["files"] += 1
            result["total_size"] += int(info.file_size or 0)
            result["total_compressed"] += int(info.compress_size or 0)
        display = f"{prefix}{raw_name}" if prefix else raw_name
        if budget["detail_left"] <= 0 and budget["entries_left"] <= 0:
            result["truncated"] = True
            result["skipped"] += 1
            continue
        if budget["entries_left"] <= 0 or len(result["entries"]) >= ZIP_MAX_ENTRIES:
            result["truncated"] = True
            result["skipped"] += 1
            continue
        budget["entries_left"] -= 1
        encrypted = bool(info.flag_bits & 0x1)
        entry = {
            "name": display,
            "size": int(info.file_size or 0),
            "compressed_size": int(info.compress_size or 0),
            "ratio": _zip_ratio(int(info.compress_size or 0), int(info.file_size or 0)),
            "encrypted": encrypted,
            "nested": depth > 0,
            "sha256": "",
            "verdict": "skipped",
            "verdict_ru": VERDICT_LABELS["skipped"],
            "note": "",
            "matches": [],
            "detections": [],
        }
        if encrypted:
            entry["note"] = "Запись зашифрована — содержимое недоступно"
            result["encrypted"] += 1
            result["skipped"] += 1
            result["entries"].append(entry)
            continue
        if entry["size"] > ZIP_MAX_ENTRY_BYTES:
            entry["note"] = f"Размер записи больше лимита {ZIP_MAX_ENTRY_BYTES // (1024 * 1024)} МБ"
            result["skipped"] += 1
            result["entries"].append(entry)
            continue
        base = raw_name.rsplit("/", 1)[-1]
        ext = os.path.splitext(base)[1].lower()
        is_nested_zip = ext == ".zip"
        if is_nested_zip and depth >= ZIP_MAX_DEPTH:
            entry["note"] = f"Превышена глубина вложенности архивов ({ZIP_MAX_DEPTH})"
            result["skipped"] += 1
            result["entries"].append(entry)
            continue
        if budget["detail_left"] <= 0 or budget["bytes_left"] <= 0:
            entry["note"] = "Достигнут лимит объёма или числа анализируемых записей архива"
            result["skipped"] += 1
            result["entries"].append(entry)
            continue
        data = _read_zip_entry(zf, info, budget, cancel)
        if data is None:
            entry["note"] = "Не удалось прочитать запись (повреждение или лимит объёма)"
            result["skipped"] += 1
            result["errors"] += 1
            result["entries"].append(entry)
            continue
        if is_nested_zip:
            entry["note"] = "Вложенный ZIP-архив (содержимое проверено)"
            result["nested_archives"] = result.get("nested_archives", 0) + 1
            result["entries"].append(entry)
            try:
                nested = zipfile.ZipFile(io.BytesIO(data), "r")
            except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, RuntimeError, ValueError):
                entry["note"] = "Повреждённый вложенный ZIP-архив"
                result["errors"] += 1
                result["skipped"] += 1
                entry["verdict_ru"] = "Ошибка"
                continue
            threats_before = result["threats"]
            suspicious_before = result["suspicious"]
            with nested:
                _collect_zip(nested, result, f"{display} → ", depth + 1, budget, windows_dir, cancel, top_path)
            if result["threats"] > threats_before:
                entry["verdict"] = "threat"
            elif result["suspicious"] > suspicious_before:
                entry["verdict"] = "suspicious"
            else:
                entry["verdict"] = "clean"
            entry["verdict_ru"] = VERDICT_LABELS[entry["verdict"]]
            continue
        result["scanned"] += 1
        budget["detail_left"] -= 1
        entry["sha256"] = hashlib.sha256(data).hexdigest()
        matches = _scan_buffer(data, base, windows_dir, in_archive=True)
        entry["matches"] = _ordered_matches(matches)
        detection = _aggregate(matches, f"{top_path} → {display}", entry=display)
        if detection is not None:
            entry["detections"] = [detection]
            entry["verdict"] = "threat" if detection["severity"] == "high" else "suspicious"
            entry["verdict_ru"] = VERDICT_LABELS[entry["verdict"]]
            result["detections"].append(detection)
            if entry["verdict"] == "threat":
                result["threats"] += 1
            else:
                result["suspicious"] += 1
        else:
            entry["verdict"] = "clean"
            entry["verdict_ru"] = VERDICT_LABELS["clean"]
        result["entries"].append(entry)


def _analyze_zip(path: str, windows_dir: str | None, cancel: threading.Event | None) -> dict:
    result = {
        "valid": False,
        "error": "",
        "entries": [],
        "files": 0,
        "dirs": 0,
        "total_size": 0,
        "total_compressed": 0,
        "scanned": 0,
        "skipped": 0,
        "encrypted": 0,
        "errors": 0,
        "truncated": False,
        "nested_archives": 0,
        "threats": 0,
        "suspicious": 0,
        "detections": [],
    }
    try:
        zf = zipfile.ZipFile(path, "r")
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, RuntimeError, ValueError) as exc:
        result["error"] = f"Не удалось открыть архив: {exc}"
        return result
    result["valid"] = True
    budget = {"bytes_left": ZIP_MAX_TOTAL_BYTES, "detail_left": ZIP_MAX_DETAIL_ENTRIES, "entries_left": ZIP_MAX_ENTRIES}
    with zf:
        _collect_zip(zf, result, "", 0, budget, windows_dir, cancel, path)
    return result


# ---------------------------------------------------------------------------
# Single file check
# ---------------------------------------------------------------------------

def _blank_file_report(path: str) -> dict:
    base = os.path.basename(path)
    return {
        "kind": KIND_FILE,
        "path": path,
        "name": base,
        "dir": os.path.dirname(path),
        "size": 0,
        "size_human": format_size(0),
        "created": "",
        "modified": "",
        "accessed": "",
        "attributes": [],
        "entropy": None,
        "entropy_bytes": 0,
        "read_bytes": 0,
        "analyzed_bytes": 0,
        "truncated": False,
        "hashes": {"md5": "", "sha1": "", "sha256": ""},
        "type": {
            "ext": os.path.splitext(base.lower())[1], "ext_label": os.path.splitext(base.lower())[1] or "без расширения",
            "label": "Не определён", "magic": "—", "mime": "", "is_text": False, "encoding": "",
            "is_zip": False, "is_pe": False,
        },
        "pe": None,
        "version": None,
        "signature": None,
        "zip": None,
        "strings": _empty_strings(),
        "hexdump": [],
        "matches": [],
        "detections": [],
        "verdict": "clean",
        "verdict_ru": VERDICT_LABELS["clean"],
        "error": None,
        "cancelled": False,
        "notes": [],
        "duration": 0.0,
        "generated_at": _now_utc(),
    }


def _check_file(path: str, *, windows_dir: str | None = None, progress=None,
                cancel: threading.Event | None = None, zip_enabled: bool = True,
                emit_progress: bool = True) -> dict:
    started = time.monotonic()
    path = os.path.abspath(str(path))
    base = os.path.basename(path)
    report = _blank_file_report(path)
    last_emit = [0.0]
    read_total = 0

    def emit(stage: str, force: bool = False) -> None:
        if not emit_progress or progress is None:
            return
        now = time.monotonic()
        if not force and (now - last_emit[0]) < PROGRESS_INTERVAL:
            return
        last_emit[0] = now
        frac = (read_total / size * 100.0) if size > 0 else 100.0
        _emit(progress, {
            "phase": "file", "current": path, "name": base, "stage": stage,
            "bytes_done": read_total, "bytes_total": size,
            "file_percent": round(min(100.0, frac), 1),
        })

    def fail(message: str) -> dict:
        report["error"] = message
        report["verdict"] = "error"
        report["verdict_ru"] = VERDICT_LABELS["error"]
        report["duration"] = round(time.monotonic() - started, 3)
        return report

    def cancelled() -> dict:
        report["cancelled"] = True
        report["verdict"] = "cancelled"
        report["verdict_ru"] = VERDICT_LABELS["cancelled"]
        report["duration"] = round(time.monotonic() - started, 3)
        return report

    try:
        st = os.stat(path)
    except OSError as exc:
        return fail(f"Не удалось получить сведения о файле: {exc}")
    if not stat.S_ISREG(st.st_mode):
        return fail("Путь не является обычным файлом")
    size = int(st.st_size)
    report["size"] = size
    report["size_human"] = format_size(size)
    report["modified"] = _local_time(st.st_mtime)
    report["created"] = _local_time(st.st_ctime)
    report["accessed"] = _local_time(st.st_atime)
    attrs = int(getattr(st, "st_file_attributes", 0) or 0)
    report["attributes"] = [label for bit, label in FILE_ATTRIBUTES if attrs & bit]
    if not report["attributes"] and not (st.st_mode & stat.S_IWRITE):
        report["attributes"] = ["Только чтение"]

    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    head = bytearray()
    chunks: list[bytes] = []
    stored = 0
    try:
        emit("Чтение и хэширование…", force=True)
        with open(path, "rb") as fh:
            while True:
                _check_cancel(cancel)
                chunk = fh.read(scanner.READ_CHUNK)
                if not chunk:
                    break
                read_total += len(chunk)
                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)
                if len(head) < scanner.HEAD_BYTES:
                    head.extend(chunk[: scanner.HEAD_BYTES - len(head)])
                if stored < MAX_ANALYZE_BYTES:
                    part = chunk[: MAX_ANALYZE_BYTES - stored]
                    chunks.append(part)
                    stored += len(part)
                emit("Чтение и хэширование…")
    except _Cancelled:
        return cancelled()
    except OSError as exc:
        return fail(f"Не удалось прочитать файл: {exc}")

    report["read_bytes"] = read_total
    report["analyzed_bytes"] = stored
    report["truncated"] = stored < read_total or size > MAX_ANALYZE_BYTES
    report["hashes"] = {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}
    data = b"".join(chunks)
    del chunks
    entropy_sample = data[:ENTROPY_SAMPLE_BYTES]
    report["entropy"] = round(shannon_entropy_bytes(entropy_sample), 3)
    report["entropy_bytes"] = len(entropy_sample)
    report["hexdump"] = _hexdump(data)
    head_bytes = bytes(head)
    ext = os.path.splitext(base.lower())[1]

    try:
        emit("Анализ сигнатур и эвристик…", force=True)
        _check_cancel(cancel)
        matches = _scan_buffer(data, base, windows_dir, in_archive=False)
        full_rule = sig.HASH_SIGNATURES.get(sha256.hexdigest())
        if full_rule is not None and all(m["rule"] != full_rule["id"] for m in matches):
            matches.append({
                "rule": full_rule["id"], "name": full_rule["name"], "severity": full_rule["severity"],
                "category": full_rule["category"], "reason": full_rule["description"],
            })
        _check_cancel(cancel)

        pe = None
        if head_bytes[:2] == b"MZ" and len(head_bytes) >= 0x40:
            try:
                with open(path, "rb") as fh:
                    def read_at(off: int, n: int, fh=fh) -> bytes:
                        if off < 0 or n <= 0:
                            return b""
                        fh.seek(off)
                        return fh.read(n)
                    pe = peinfo.parse_pe_extended(head_bytes, read_at, size)
            except OSError as exc:
                log.debug("filecheck: PE parse failed for %s: %s", path, exc)
                pe = None
            if pe is not None:
                upper = {s["name"].upper() for s in pe.get("sections", [])}
                pe["packers"] = [label for label, markers in sig.PACKER_SECTIONS.items() if upper & set(markers)]
                pe["high_entropy_sections"] = [
                    s["name"] for s in pe.get("sections", [])
                    if s.get("entropy") is not None and s["entropy"] >= 7.2
                ]
        report["pe"] = pe
        type_info = _detect_type(head_bytes, base, pe, size)
        report["type"] = type_info
        _check_cancel(cancel)

        emit("Проверка цифровой подписи и ресурса версии…", force=True)
        version = None
        signature = None
        if pe is not None or ext in AUTHENTICODE_EXTENSIONS:
            try:
                version = peinfo.get_version_info(path)
            except Exception:  # noqa: BLE001 - optional metadata
                log.debug("filecheck: version info failed for %s", path, exc_info=True)
                version = None
            try:
                signature = peinfo.verify_signature(path)
            except Exception:  # noqa: BLE001 - optional metadata
                log.debug("filecheck: signature check failed for %s", path, exc_info=True)
                signature = None
        report["version"] = version
        report["signature"] = signature
        _check_cancel(cancel)

        if zip_enabled and (type_info.get("is_zip") or ext == ".zip"
                            or (len(head_bytes) >= 4 and head_bytes[:4] in ZIP_MAGICS)):
            emit("Анализ ZIP-архива…", force=True)
            report["zip"] = _analyze_zip(path, windows_dir, cancel)
            _check_cancel(cancel)

        emit("Поиск строк, ссылок и ключей реестра…", force=True)
        report["strings"] = _extract_strings(data)
        _check_cancel(cancel)
    except _Cancelled:
        return cancelled()
    except Exception as exc:  # noqa: BLE001 - a malformed file must never crash the page
        log.exception("filecheck: analysis failed for %s", path)
        return fail(f"Внутренняя ошибка анализа: {exc}")

    own = _aggregate(matches, path)
    detections: list[dict] = []
    if own is not None:
        detections.append(own)
    zip_info = report.get("zip")
    if isinstance(zip_info, dict) and zip_info.get("detections"):
        detections.extend(zip_info["detections"])
    detections.sort(key=lambda d: (scanner.SEVERITY_RANK.get(d.get("severity"), 9), d.get("location", "").lower()))
    report["matches"] = _ordered_matches(matches)
    report["detections"] = detections
    verdict = _verdict_from_detections(detections)
    report["verdict"] = verdict
    report["verdict_ru"] = VERDICT_LABELS[verdict]

    notes = report["notes"]
    if report["truncated"]:
        notes.append(
            f"Файл больше {MAX_ANALYZE_BYTES // (1024 * 1024)} МБ: сигнатуры, эвристики, PE-разбор и строки "
            "проверены только по первым байтам файла; хэши рассчитаны по всему файлу."
        )
    if report["entropy_bytes"] and report["entropy_bytes"] < size:
        notes.append(
            f"Энтропия оценена по первым {format_size(report['entropy_bytes'])} файла."
        )
    if zip_info:
        if not zip_info.get("valid"):
            notes.append(f"ZIP-архив не открыт: {zip_info.get('error')}")
        elif zip_info.get("truncated"):
            notes.append("В архиве слишком много записей — часть записей не проанализирована.")
        if zip_info.get("detections"):
            notes.append(
                f"Внутри ZIP-архива обнаружений: {len(zip_info['detections'])} "
                f"(угроз: {zip_info.get('threats', 0)}, подозрений: {zip_info.get('suspicious', 0)}). "
                "Архив исследован в памяти без распаковки на диск."
            )
    report["duration"] = round(time.monotonic() - started, 3)
    emit("Готово", force=True)
    return report


def _write_file_journal(report: dict) -> None:
    try:
        details = (
            f"объект: {report.get('path', '')}; вердикт: {report.get('verdict_ru', '')}; "
            f"обнаружений: {len(report.get('detections') or [])}; размер: {int(report.get('size') or 0)} байт; "
            f"длительность: {float(report.get('duration') or 0.0):.1f} с"
        )
        if report.get("cancelled"):
            details += "; остановлено пользователем"
        if report.get("error"):
            details += f"; ошибка: {report['error']}"
        detections = report.get("detections") or []
        if detections:
            shown = "; ".join(f"{d.get('name')} — {d.get('location')}" for d in detections[:5])
            if len(detections) > 5:
                shown += f"; и ещё {len(detections) - 5}"
            details += f"; найдено: {shown}"
        log_action("Проверка файла", details, ok=True)
    except Exception:  # noqa: BLE001 - journal must never break the check
        log.exception("filecheck: failed to write action journal")


def check_file(path: str, *, zip_enabled: bool = True, windows_dir: str | None = None,
               progress=None, cancel: threading.Event | None = None) -> dict:
    """Deeply check one file (read-only) and return a detailed report dictionary."""
    report = _check_file(
        path, windows_dir=windows_dir, progress=progress, cancel=cancel, zip_enabled=bool(zip_enabled),
    )
    if not report.get("cancelled"):
        _write_file_journal(report)
    return report


# ---------------------------------------------------------------------------
# Folder check
# ---------------------------------------------------------------------------

def _collect_folder_files(root: str, cancel: threading.Event | None) -> tuple[list[tuple[str, int]], int, bool]:
    files: list[tuple[str, int]] = []
    dir_errors = 0
    truncated = False
    stack = [root]
    while stack:
        _check_cancel(cancel)
        current = stack.pop()
        try:
            it = os.scandir(current)
        except OSError:
            dir_errors += 1
            continue
        with it:
            for entry in it:
                _check_cancel(cancel)
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    dir_errors += 1
                    continue
                is_reparse = (
                    bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
                    or stat.S_ISLNK(st.st_mode)
                )
                if stat.S_ISDIR(st.st_mode):
                    if not is_reparse:
                        stack.append(entry.path)
                elif stat.S_ISREG(st.st_mode):
                    if is_reparse:
                        continue
                    if len(files) >= MAX_FOLDER_FILES:
                        truncated = True
                        continue
                    files.append((entry.path, int(st.st_size)))
    files.sort(key=lambda item: item[0].lower())
    return files, dir_errors, truncated


def _write_folder_journal(result: dict) -> None:
    try:
        details = (
            f"объект: {result.get('path', '')} (папка); файлов проверено: {result.get('files_checked', 0)} "
            f"из {result.get('files_total', 0)}; угроз: {result.get('threats', 0)}, "
            f"подозрений: {result.get('suspicious', 0)}, ошибок: {result.get('errors', 0)}; "
            f"длительность: {float(result.get('duration') or 0.0):.1f} с"
        )
        if result.get("cancelled"):
            details += "; остановлено пользователем"
        findings: list[dict] = []
        for rep in result.get("files") or []:
            findings.extend(rep.get("detections") or [])
        if findings:
            shown = "; ".join(f"{d.get('name')} — {d.get('location')}" for d in findings[:5])
            if len(findings) > 5:
                shown += f"; и ещё {len(findings) - 5}"
            details += f"; найдено: {shown}"
        log_action("Проверка файла", details, ok=True)
    except Exception:  # noqa: BLE001
        log.exception("filecheck: failed to write action journal")


def check_folder(path: str, *, zip_enabled: bool = True, windows_dir: str | None = None,
                 progress=None, cancel: threading.Event | None = None) -> dict:
    """Deeply check every file in a folder (recursively, read-only) and return a summary report."""
    started = time.monotonic()
    root = os.path.abspath(str(path))
    base = os.path.basename(root.rstrip("\\/")) or root
    result: dict = {
        "kind": KIND_FOLDER,
        "path": root,
        "name": base,
        "generated_at": _now_utc(),
        "files_total": 0,
        "files_checked": 0,
        "threats": 0,
        "suspicious": 0,
        "clean": 0,
        "errors": 0,
        "dir_errors": 0,
        "bytes_total": 0,
        "duration": 0.0,
        "cancelled": False,
        "truncated": False,
        "zip_enabled": bool(zip_enabled),
        "verdict": "clean",
        "verdict_ru": VERDICT_LABELS["clean"],
        "error": None,
        "files": [],
        "detections": [],
        "notes": [],
    }
    if not os.path.isdir(root):
        result["error"] = "Путь не является папкой"
        result["verdict"] = "error"
        result["verdict_ru"] = VERDICT_LABELS["error"]
        result["duration"] = round(time.monotonic() - started, 3)
        return result

    try:
        files, dir_errors, truncated = _collect_folder_files(root, cancel)
    except _Cancelled:
        files, dir_errors, truncated = [], 0, False
        result["cancelled"] = True
    result["dir_errors"] = dir_errors
    result["truncated"] = truncated
    total = len(files)
    result["files_total"] = total
    reports: list[dict] = result["files"]
    if progress is not None and not result["cancelled"]:
        _emit(progress, {
            "phase": "folder", "current": root, "name": base, "stage": "Подготовка списка файлов…",
            "files_done": 0, "files_total": total, "files_checked": 0, "percent": 0.0,
        })

    for index, (fpath, _fsize) in enumerate(files):
        if result["cancelled"]:
            break
        if cancel is not None and cancel.is_set():
            result["cancelled"] = True
            break

        def on_file_progress(snap: dict, index: int = index) -> None:
            if progress is None:
                return
            frac = float(snap.get("file_percent") or 0.0) / 100.0
            overall = ((index + frac) / total * 100.0) if total else 100.0
            payload = dict(snap)
            payload.update({
                "phase": "folder", "files_done": index, "files_total": total,
                "files_checked": len(reports), "percent": round(min(100.0, overall), 1),
                "current": snap.get("current") or fpath, "name": os.path.basename(fpath),
            })
            _emit(progress, payload)

        report = _check_file(
            fpath, windows_dir=windows_dir, progress=on_file_progress, cancel=cancel,
            zip_enabled=bool(zip_enabled),
        )
        if report.get("cancelled"):
            result["cancelled"] = True
            break
        reports.append(report)
        verdict = report.get("verdict")
        if verdict == "threat":
            result["threats"] += 1
        elif verdict == "suspicious":
            result["suspicious"] += 1
        elif verdict == "error":
            result["errors"] += 1
        else:
            result["clean"] += 1
        result["bytes_total"] += int(report.get("size") or 0)
        for det in report.get("detections") or []:
            result["detections"].append(det)

    result["files_checked"] = len(reports)
    result["errors"] += dir_errors
    result["detections"].sort(
        key=lambda d: (scanner.SEVERITY_RANK.get(d.get("severity"), 9), d.get("location", "").lower())
    )
    if result["threats"]:
        verdict = "threat"
    elif result["suspicious"]:
        verdict = "suspicious"
    elif result["cancelled"]:
        verdict = "cancelled"
    elif result["clean"] == 0 and result["errors"]:
        verdict = "error"
    else:
        verdict = "clean"
    result["verdict"] = verdict
    result["verdict_ru"] = VERDICT_LABELS[verdict]
    if truncated:
        result["notes"].append(
            f"В папке больше {MAX_FOLDER_FILES} файлов: проверены первые {MAX_FOLDER_FILES} (по алфавиту)."
        )
    if dir_errors:
        result["notes"].append(f"Не удалось открыть папок или прочитать записей: {dir_errors}.")
    if result["cancelled"]:
        result["notes"].append("Проверка остановлена пользователем — результаты неполные.")
    result["duration"] = round(time.monotonic() - started, 3)
    if progress is not None and not result["cancelled"]:
        _emit(progress, {
            "phase": "done", "current": root, "name": base, "stage": "Готово",
            "files_done": result["files_checked"], "files_total": total,
            "files_checked": result["files_checked"], "percent": 100.0,
        })
    _write_folder_journal(result)
    return result


def check_path(path: str, *, zip_enabled: bool = True, windows_dir: str | None = None,
               progress=None, cancel: threading.Event | None = None) -> dict:
    """Check a file or a folder depending on what ``path`` points to."""
    target = os.path.abspath(str(path))
    if os.path.isdir(target):
        return check_folder(target, zip_enabled=zip_enabled, windows_dir=windows_dir, progress=progress, cancel=cancel)
    return check_file(target, zip_enabled=zip_enabled, windows_dir=windows_dir, progress=progress, cancel=cancel)


# ---------------------------------------------------------------------------
# Text reports
# ---------------------------------------------------------------------------

def _detection_lines(detection: dict, indent: str = "") -> list[str]:
    lines: list[str] = []
    lines.append(f"{indent}[{detection.get('severity_ru', '')}] {detection.get('name', '')}")
    if detection.get("entry"):
        lines.append(f"{indent}  Расположение: {detection.get('location', '')}")
    lines.append(f"{indent}  Категория: {detection.get('category', '')} · Правила: {', '.join(detection.get('rules') or [])}")
    matches = detection.get("matches") or []
    if matches:
        for m in matches:
            sev = scanner.SEVERITY_LABELS.get(m.get("severity"), m.get("severity", ""))
            lines.append(f"{indent}  • [{sev}] {m.get('rule')} — {m.get('name')}: {m.get('reason')}")
    else:
        lines.append(f"{indent}  Причина: {detection.get('reason', '')}")
    return lines


def _verdict_line(report: dict, kind_label: str) -> str:
    verdict = report.get("verdict", "clean")
    detections = report.get("detections") or []
    if verdict == "threat":
        high = sum(1 for d in detections if d.get("severity") == "high")
        return f"Вердикт: УГРОЗА — обнаружений с высокой опасностью: {high} (всего срабатываний: {len(detections)})"
    if verdict == "suspicious":
        return f"Вердикт: ПОДОЗРИТЕЛЬНО — сработало эвристик: {len(detections)}"
    if verdict == "cancelled":
        return "Вердикт: ПРОВЕРКА ОСТАНОВЛЕНА — результаты неполные"
    if verdict == "error":
        detail = report.get("error") or (
            "ошибки доступа или чтения файлов" if report.get("kind") == KIND_FOLDER else "неизвестная ошибка"
        )
        return f"Вердикт: НЕ УДАЛОСЬ ПРОВЕРИТЬ — {detail}"
    return f"Вердикт: ЧИСТО — совпадений со встроенной базой {sig.DB_VERSION} и эвристиками не найдено"


def _format_hashes(report: dict) -> list[str]:
    hashes = report.get("hashes") or {}
    return [
        "--- Хэши ---",
        f"MD5:     {hashes.get('md5', '')}",
        f"SHA-1:   {hashes.get('sha1', '')}",
        f"SHA-256: {hashes.get('sha256', '')}",
    ]


def _format_signature(signature: dict | None, ext: str) -> list[str]:
    lines = ["--- Цифровая подпись (Authenticode) ---"]
    if not signature:
        if ext and ext not in AUTHENTICODE_EXTENSIONS:
            lines.append("Не проверялась: файл не является исполняемым или подписываемым (для таких типов встроенная подпись не применяется).")
        else:
            lines.append("Проверка подписи недоступна или не выполнялась.")
        return lines
    lines.append(f"Статус: {signature.get('label') or 'нет данных'}")
    if signature.get("signer"):
        lines.append(f"Подписант: {signature['signer']}")
    if signature.get("issuer"):
        lines.append(f"Издатель сертификата: {signature['issuer']}")
    if signature.get("thumbprint"):
        lines.append(f"Отпечаток сертификата (SHA-1): {signature['thumbprint']}")
    if signature.get("not_before") or signature.get("not_after"):
        lines.append(f"Срок действия сертификата: {signature.get('not_before', '')} — {signature.get('not_after', '')}")
    if signature.get("code") is not None:
        lines.append(f"Код WinVerifyTrust: 0x{int(signature['code']):08X}")
    lines.append("Примечание: проверка отзыва сертификата не выполнялась (офлайн-режим, используются кэшированные данные).")
    return lines


def _format_pe(pe: dict | None) -> list[str]:
    if not pe:
        return ["--- PE-заголовок ---", "Файл не является исполняемым файлом Windows (PE)."]
    lines = ["--- PE-заголовок ---"]
    lines.append(f"Архитектура: {pe.get('machine_label', '')}")
    lines.append(f"Тип образа: {'DLL' if pe.get('is_dll') else 'приложение (EXE)'}")
    lines.append(f"Подсистема: {pe.get('subsystem_label', '')}")
    lines.append(f"Компиляция (метка времени PE): {pe.get('compile_time', '')}")
    lines.append(f"Версия компоновщика: {pe.get('linker_version', '')}")
    lines.append(f"Точка входа: RVA 0x{int(pe.get('entry_point') or 0):X}")
    lines.append(f"База образа: 0x{int(pe.get('image_base') or 0):X}")
    lines.append(f"Размер образа: {format_size(int(pe.get('size_of_image') or 0))}")
    lines.append(f"Размер кода: {format_size(int(pe.get('size_of_code') or 0))}")
    lines.append(f"Размер заголовков: {format_size(int(pe.get('size_of_headers') or 0))}")
    lines.append(
        f"Выравнивание: секций 0x{int(pe.get('section_alignment') or 0):X}, файлов 0x{int(pe.get('file_alignment') or 0):X}"
    )
    lines.append(f"Контрольная сумма: 0x{int(pe.get('checksum') or 0):08X}")
    lines.append(f"Версии: ОС {pe.get('os_version', '')}, образ {pe.get('image_version', '')}, подсистема {pe.get('subsystem_version', '')}")
    chars = ", ".join(pe.get("characteristics") or []) or "нет"
    lines.append(f"Характеристики файла: {chars}")
    dll_chars = ", ".join(pe.get("dll_characteristics") or []) or "нет"
    lines.append(f"Характеристики DLL: {dll_chars}")
    packers = pe.get("packers") or []
    lines.append("Упаковщики / защитники (по именам секций): " + (", ".join(packers) if packers else "не обнаружены"))
    high = pe.get("high_entropy_sections") or []
    lines.append("Секции с высокой энтропией (≥ 7,2): " + (", ".join(high) if high else "нет"))
    lines.append(f"Данные после секций (overlay): {format_size(int(pe.get('overlay_size') or 0))}")
    sec_dir = pe.get("security_directory") or (0, 0)
    if sec_dir and sec_dir[0]:
        lines.append(f"Каталог сертификатов в PE: есть (RVA 0x{int(sec_dir[0]):X}, размер {_spaced_int(int(sec_dir[1]))} байт)")
    else:
        lines.append("Каталог сертификатов в PE: отсутствует")
    lines.append(
        f"Другие каталоги данных: ресурсы — {'есть' if pe.get('has_resources') else 'нет'}, "
        f"релокации — {'есть' if pe.get('has_relocations') else 'нет'}"
    )
    sections = pe.get("sections") or []
    lines.append(f"Разделы PE ({len(sections)}):")
    lines.append("  Имя       RVA         Вирт.размер  Смещение    Размер      Права  Энтропия  Типы")
    for s in sections:
        entropy = s.get("entropy")
        entropy_text = f"{entropy:.3f}".replace(".", ",") if isinstance(entropy, (int, float)) else "—"
        kinds = ", ".join(s.get("kinds") or []) or "—"
        lines.append(
            f"  {str(s.get('name', ''))[:8]:<8}  0x{int(s.get('virtual_address') or 0):08X}  "
            f"0x{int(s.get('virtual_size') or 0):08X}   0x{int(s.get('raw_pointer') or 0):08X}  "
            f"0x{int(s.get('raw_size') or 0):08X}  {s.get('perms') or '---'}    {entropy_text:<8}  {kinds}"
        )
    imports = pe.get("imports") or []
    lines.append(f"Импортируемые библиотеки ({len(imports)}):")
    if not imports:
        lines.append("  Импорт не разобран или таблица импорта отсутствует.")
    for dll in imports:
        funcs = dll.get("functions") or []
        total = int(dll.get("functions_total") or len(funcs))
        tail = f", … (показаны первые {len(funcs)} из {total})" if dll.get("truncated") or total > len(funcs) else ""
        lines.append(f"  {dll.get('name', '')} — функций: {total}: {', '.join(funcs) if funcs else 'нет'}{tail}")
    if pe.get("imports_truncated"):
        lines.append("  (список библиотек ограничен при разборе)")
    suspicious = pe.get("suspicious_imports") or []
    lines.append(f"Подозрительные импорты ({len(suspicious)}):")
    if not suspicious:
        lines.append("  не найдены")
    for item in suspicious:
        lines.append(f"  {item.get('dll', '')}!{item.get('function', '')} — {item.get('label', '')}")
    return lines


def _format_version(version: dict | None) -> list[str]:
    lines = ["--- Версия и метаданные ---"]
    if not version:
        lines.append("Ресурс версии отсутствует.")
        return lines
    fixed = version.get("fixed") or {}
    if fixed:
        lines.append(
            f"Версия файла: {fixed.get('file_version', '')} · версия продукта: {fixed.get('product_version', '')}"
        )
        flags = ", ".join(fixed.get("file_flags") or [])
        extra = f" · флаги: {flags}" if flags else ""
        subtype = f" ({fixed['file_subtype_label']})" if fixed.get("file_subtype_label") else ""
        lines.append(f"Тип ресурса: {fixed.get('file_type', '')}{subtype}{extra}")
    strings = version.get("strings") or {}
    if strings:
        lines.append("Строки ресурса версии:")
        for key, value in strings.items():
            lines.append(f"  {key}: {value}")
    return lines


def _format_zip(zip_info: dict | None) -> list[str]:
    if zip_info is None:
        return []
    lines = ["--- Содержимое ZIP-архива (без распаковки на диск) ---"]
    if not zip_info.get("valid"):
        lines.append(f"Архив не удалось открыть: {zip_info.get('error', 'неизвестная ошибка')}")
        return lines
    lines.append(
        f"Файлов в архиве: {zip_info.get('files', 0)}, папок: {zip_info.get('dirs', 0)}; "
        f"суммарный размер: {format_size(int(zip_info.get('total_size') or 0))}; "
        f"сжатый размер: {format_size(int(zip_info.get('total_compressed') or 0))}"
    )
    lines.append(
        f"Проанализировано записей: {zip_info.get('scanned', 0)}, пропущено: {zip_info.get('skipped', 0)}, "
        f"зашифровано: {zip_info.get('encrypted', 0)}, ошибок: {zip_info.get('errors', 0)}; "
        f"угроз: {zip_info.get('threats', 0)}, подозрений: {zip_info.get('suspicious', 0)}"
    )
    entries = zip_info.get("entries") or []
    if not entries:
        lines.append("Записей для отображения нет.")
    for entry in entries:
        ratio = entry.get("ratio")
        ratio_text = f", сжатие {ratio}%" if ratio is not None else ""
        nested = " (вложенный архив)" if entry.get("nested") else ""
        lines.append(
            f"  [{entry.get('verdict_ru', '')}] {entry.get('name', '')}{nested} — "
            f"{format_size(int(entry.get('size') or 0))}, сжато {_spaced_int(int(entry.get('compressed_size') or 0))} байт{ratio_text}"
        )
        if entry.get("sha256"):
            lines.append(f"      SHA-256: {entry['sha256']}")
        if entry.get("note"):
            lines.append(f"      Примечание: {entry['note']}")
        for det in entry.get("detections") or []:
            lines.append(f"      Обнаружение: {det.get('name', '')} — {det.get('reason', '')}")
            lines.append(f"      Правила: {', '.join(det.get('rules') or [])}")
    return lines


def _format_hexdump(rows: list[dict]) -> list[str]:
    lines = [f"--- Первые байты (hex, до {HEXDUMP_BYTES} байт) ---"]
    if not rows:
        lines.append("Файл пуст.")
        return lines
    for row in rows:
        lines.append(f"{int(row.get('offset') or 0):08X}  {row.get('hex', ''):<48}  |{row.get('ascii', '')}|")
    return lines


def _format_strings(strings: dict | None) -> list[str]:
    strings = strings or _empty_strings()
    lines = ["--- Строки и индикаторы ---"]
    lines.append(
        f"Извлечено строк: {strings.get('extracted_total', 0)}; просканировано байт: "
        f"{_spaced_int(int(strings.get('scan_bytes') or 0))}"
        + (" (просканирована только начальная часть файла)" if strings.get("truncated") else "")
    )
    suspicious = strings.get("suspicious") or []
    lines.append(f"Подозрительные строки ({len(suspicious)}):")
    if not suspicious:
        lines.append("  не найдены")
    for item in suspicious:
        lines.append(f"  • {item}")
    groups = (
        ("URL", "urls"), ("IP-адреса", "ips"), ("Адреса эл. почты", "emails"),
        ("Ключи реестра", "registry"), ("Пути", "paths"),
    )
    any_group = False
    for label, key in groups:
        values = strings.get(key) or []
        if not values:
            continue
        any_group = True
        lines.append(f"{label} ({len(values)}):")
        for value in values:
            lines.append(f"  • {value}")
    if not any_group:
        lines.append("URL, IP-адреса, адреса эл. почты, ключи реестра и пути не найдены.")
    return lines


def format_vt_section(vt: dict | None) -> list[str]:
    if not vt:
        return []
    stats = vt.get("stats") or {}
    total = int(vt.get("engines_total") or 0)
    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    lines = ["", "--- VirusTotal (virustotal.com) ---"]
    source = vt.get("source")
    if source == "lookup":
        lines.append("Источник: поиск по SHA-256 (файл не передавался в VirusTotal)")
    elif source == "upload":
        lines.append("Источник: файл загружен в VirusTotal и проанализирован")
    else:
        lines.append(f"Источник: {source or 'неизвестно'}")
    if vt.get("gui_url"):
        lines.append(f"Отчёт на сайте: {vt['gui_url']}")
    if vt.get("found") is False:
        lines.append("Файл отсутствует в базе VirusTotal.")
        return lines
    lines.append(f"Обнаружений: {malicious + suspicious} из {total} (вредоносных: {malicious}, подозрительных: {suspicious})")
    lines.append(
        f"Без обнаружений: {int(stats.get('undetected') or 0)} · без поддержки типа: "
        f"{int(stats.get('type-unsupported') or 0)} · тайм-аут: {int(stats.get('timeout') or 0)} · "
        f"ошибки: {int(stats.get('failure') or 0)}"
    )
    reputation = vt.get("reputation")
    if reputation is not None:
        lines.append(f"Репутация: {reputation}")
    votes = vt.get("votes") or {}
    lines.append(f"Голоса: за вредоносный — {int(votes.get('malicious') or 0)}, за безопасный — {int(votes.get('harmless') or 0)}")
    if vt.get("meaningful_name"):
        lines.append(f"Имя в базе: {vt['meaningful_name']}")
    if vt.get("type_description"):
        lines.append(f"Тип по версии VirusTotal: {vt['type_description']}")
    if vt.get("size") is not None:
        lines.append(f"Размер по версии VirusTotal: {format_size(int(vt['size']))}")
    if vt.get("times_submitted") is not None:
        lines.append(f"Файл отправляли на проверку: {vt['times_submitted']} раз")
    if vt.get("threat_label"):
        lines.append(f"Метка угрозы: {vt['threat_label']}")
    if vt.get("tags"):
        lines.append("Теги: " + ", ".join(vt["tags"]))
    dates = (
        ("Первая отправка", "first_submission_date"), ("Последняя отправка", "last_submission_date"),
        ("Последний анализ", "last_analysis_date"), ("Последнее изменение", "last_modification_date"),
    )
    for label, key in dates:
        if vt.get(key):
            lines.append(f"{label}: {vt[key]}")
    signature_info = vt.get("signature_info") or {}
    if signature_info:
        lines.append("Сведения о подписи (VirusTotal):")
        for key, value in signature_info.items():
            lines.append(f"  {key}: {value}")
    detections = vt.get("detections") or []
    lines.append(f"Срабатывания антивирусов ({len(detections)}):")
    if not detections:
        lines.append("  нет")
    for det in detections:
        sev = "Вредоносное" if det.get("category") == "malicious" else "Подозрительное"
        version = f" {det.get('version')}" if det.get("version") else ""
        update = f", базы {det.get('update')}" if det.get("update") else ""
        lines.append(f"  [{sev}] {det.get('engine', '')}{version}{update}: {det.get('result', '')}")
    return lines


def format_file_report(report: dict, vt: dict | None = None) -> str:
    """Render a single-file report as detailed Russian text."""
    kind = report.get("kind") or KIND_FILE
    if kind == KIND_FOLDER:
        return format_folder_report(report, vt)
    lines: list[str] = ["=== Отчёт о проверке файла ==="]
    lines.append(f"Сформирован: {report.get('generated_at', '')}")
    lines.append(f"Объект: {report.get('path', '')}")
    lines.append(_verdict_line(report, "файл"))
    if report.get("error") and report.get("verdict") != "error":
        lines.append(f"Примечание: {report['error']}")
    if report.get("cancelled"):
        lines.append("Проверка была остановлена пользователем до завершения — отчёт неполный.")
    lines.append("")

    detections = report.get("detections") or []
    lines.append(f"--- Обнаружения ({len(detections)}) ---")
    if not detections:
        lines.append("Обнаружений не найдено.")
    for det in detections:
        lines.extend(_detection_lines(det))
    lines.append("")

    info = report.get("type") or {}
    lines.append("--- Файл ---")
    lines.append(f"Полный путь: {report.get('path', '')}")
    lines.append(f"Размер: {report.get('size_human') or format_size(int(report.get('size') or 0))}")
    lines.append(
        f"Тип: {info.get('label', '')} · расширение: {info.get('ext_label', '')} · магия: {info.get('magic', '')}"
        + (f" · MIME: {info.get('mime')}" if info.get("mime") else "")
        + (f" · кодировка текста: {info.get('encoding')}" if info.get("encoding") else "")
    )
    lines.append(f"Изменён: {report.get('modified', '')} · создан: {report.get('created', '')} · открыт: {report.get('accessed', '')}")
    lines.append("Атрибуты: " + (", ".join(report.get("attributes") or []) or "обычный"))
    entropy = report.get("entropy")
    if entropy is not None:
        sample = int(report.get("entropy_bytes") or 0)
        note = "весь файл" if sample >= int(report.get("size") or 0) else f"первые {format_size(sample)}"
        lines.append(f"Энтропия: {float(entropy):.3f}".replace(".", ",") + f" бит/байт ({note})")
    analyzed = int(report.get("analyzed_bytes") or 0)
    total = int(report.get("size") or 0)
    if report.get("truncated"):
        lines.append(f"Проанализировано: {_spaced_int(analyzed)} из {_spaced_int(total)} байт (файл больше лимита анализа)")
    else:
        lines.append(f"Проанализировано: {_spaced_int(analyzed)} из {_spaced_int(total)} байт (полностью)")
    if report.get("error"):
        lines.append(f"Ошибка: {report['error']}")
    lines.append("")

    if any((report.get("hashes") or {}).values()):
        lines.extend(_format_hashes(report))
        lines.append("")
    ext = str(info.get("ext") or "")
    lines.extend(_format_signature(report.get("signature"), ext))
    lines.append("")
    lines.extend(_format_pe(report.get("pe")))
    lines.append("")
    lines.extend(_format_version(report.get("version")))
    lines.append("")
    zip_lines = _format_zip(report.get("zip"))
    if zip_lines:
        lines.extend(zip_lines)
        lines.append("")
    lines.extend(_format_hexdump(report.get("hexdump") or []))
    lines.append("")
    lines.extend(_format_strings(report.get("strings")))
    if vt:
        lines.extend(format_vt_section(vt))
    notes = report.get("notes") or []
    if notes:
        lines.append("")
        lines.append("--- Примечания ---")
        for note in notes:
            lines.append(f"• {note}")
    lines.append("")
    lines.append(
        f"Встроенная база сигнатур {sig.DB_VERSION} не обновляется из сети и не заменяет полноценный антивирус. "
        "Проверка выполнялась в режиме «только чтение»: файлы не изменялись, не удалялись и не запускались."
    )
    return "\n".join(lines)


def format_folder_report(result: dict, vt: dict | None = None) -> str:
    """Render a folder report: verdict, findings, files with detection and the full file list."""
    if (result.get("kind") or KIND_FOLDER) != KIND_FOLDER:
        return format_file_report(result, vt)
    lines: list[str] = ["=== Отчёт о проверке папки ==="]
    lines.append(f"Сформирован: {result.get('generated_at', '')}")
    lines.append(f"Папка: {result.get('path', '')}")
    lines.append(_verdict_line(result, "папка"))
    lines.append(
        f"Файлов найдено: {result.get('files_total', 0)}, проверено: {result.get('files_checked', 0)} · "
        f"угроз: {result.get('threats', 0)} · подозрительных: {result.get('suspicious', 0)} · "
        f"чистых: {result.get('clean', 0)} · ошибок: {result.get('errors', 0)}"
    )
    lines.append(f"Суммарный размер проверенных файлов: {format_size(int(result.get('bytes_total') or 0))}")
    duration = float(result.get("duration") or 0.0)
    lines.append("Длительность: " + f"{duration:.2f}".replace(".", ",") + " с")
    if result.get("cancelled"):
        lines.append("Проверка была остановлена пользователем до завершения — отчёт неполный.")
    lines.append("")

    detections = result.get("detections") or []
    lines.append(f"--- Обнаружения ({len(detections)}) ---")
    if not detections:
        lines.append("Обнаружений не найдено.")
    for det in detections:
        lines.append(f"[{det.get('severity_ru', '')}] {det.get('location', '')}")
        lines.append(f"  Категория: {det.get('category', '')} · Правила: {', '.join(det.get('rules') or [])}")
        for m in det.get("matches") or []:
            sev = scanner.SEVERITY_LABELS.get(m.get("severity"), m.get("severity", ""))
            lines.append(f"  • [{sev}] {m.get('rule')} — {m.get('name')}: {m.get('reason')}")
        lines.append("")

    reports = result.get("files") or []
    flagged = [r for r in reports if r.get("verdict") in ("threat", "suspicious", "error")]
    lines.append(f"--- Файлы с обнаружениями и ошибками ({len(flagged)}) ---")
    if not flagged:
        lines.append("Файлы с обнаружениями отсутствуют.")
    for rep in flagged:
        rel = os.path.relpath(rep.get("path", ""), result.get("path", "")) if result.get("path") else rep.get("name", "")
        lines.append(
            f"[{rep.get('verdict_ru', '')}] {rel} — {rep.get('size_human', '')} · {rep.get('verdict_ru', '')}"
            + (f" · ошибка: {rep['error']}" if rep.get("error") else "")
        )
        for det in rep.get("detections") or []:
            where = f" → {det['entry']}" if det.get("entry") else ""
            lines.append(f"    {det.get('name', '')}{where} ({', '.join(det.get('rules') or [])}): {det.get('reason', '')}")
    lines.append("")

    lines.append(f"--- Все проверенные файлы ({len(reports)}) ---")
    for rep in reports:
        rel = os.path.relpath(rep.get("path", ""), result.get("path", "")) if result.get("path") else rep.get("name", "")
        extra = ""
        if rep.get("detections"):
            extra = " · Обнаружения: " + "; ".join(d.get("name", "") for d in rep["detections"])
        lines.append(
            f"  [{rep.get('verdict_ru', '')}] {rel} — {rep.get('type', {}).get('label', '')} · "
            f"{rep.get('size_human', '')}{extra}"
        )
    notes = result.get("notes") or []
    if notes:
        lines.append("")
        lines.append("--- Примечания ---")
        for note in notes:
            lines.append(f"• {note}")
    if vt:
        lines.extend(format_vt_section(vt))
    lines.append("")
    lines.append(
        f"Встроенная база сигнатур {sig.DB_VERSION} не обновляется из сети и не заменяет полноценный антивирус. "
        "Проверка выполнялась в режиме «только чтение»: файлы не изменялись, не удалялись и не запускались."
    )
    return "\n".join(lines)


def format_report(result: dict, vt: dict | None = None) -> str:
    """Render a file or folder report as text."""
    if (result.get("kind") or KIND_FILE) == KIND_FOLDER:
        return format_folder_report(result, vt)
    return format_file_report(result, vt)


def report_to_json(result: dict, vt: dict | None = None) -> str:
    """Serialize a report (optionally with the VirusTotal section) to JSON."""
    if vt:
        payload = dict(result)
        payload["virustotal"] = vt
    else:
        payload = result
    return json.dumps(payload, ensure_ascii=False, indent=2)
