"""Offline file scanner: quick/full disk scans for malicious files.

Two modes:
* ``quick`` — the system drive, only files with dangerous extensions
  (executables, scripts, shortcuts, macro-enabled documents, ...);
* ``full``  — every fixed local drive, every file (with size limits).

ZIP archives are inspected without extracting them to disk: in quick mode only
entries with dangerous extensions, in full mode every entry.  Nested ZIP files
are opened up to a small depth limit.  The scanner is strictly read-only: it
only reports findings and never deletes, moves or modifies files.

Detection is performed by the built-in offline database
(:mod:`totalityx.core.signatures`): SHA-256 hashes, byte/string markers,
filename masks, PE and script heuristics, and the EICAR test signature.
"""
from __future__ import annotations

import hashlib
import io
import os
import re
import stat
import struct
import threading
import time
import zipfile
import zlib
from fnmatch import fnmatchcase
from typing import Callable

from . import signatures as sig
from .logger import get_logger, log_action

log = get_logger("scanner")

MODES: tuple[str, ...] = ("quick", "full")
MODE_LABELS = {"quick": "быстрое", "full": "полное"}
SEVERITY_RANK = {"high": 0, "medium": 1}
SEVERITY_LABELS = {"high": "Угроза", "medium": "Подозрение"}

# Safety limits: a scan must never hang on a giant file or a zip bomb.
MAX_FILE_SCAN_BYTES = 128 * 1024 * 1024
MAX_SCRIPT_BYTES = 4 * 1024 * 1024
HEAD_BYTES = 256 * 1024
READ_CHUNK = 256 * 1024
MAX_ZIP_ENTRY_BYTES = 32 * 1024 * 1024
MAX_ZIP_TOTAL_BYTES = 128 * 1024 * 1024
MAX_ZIP_ENTRIES = 5000
MAX_ZIP_DEPTH = 2
PROGRESS_INTERVAL = 0.15

_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_DRIVE_FIXED = 3

_CATEGORY_PRIORITY = {
    "Сигнатура": 0,
    "Маска имени": 1,
    "Эвристика PE": 2,
    "Эвристика скриптов": 3,
    "Эвристика": 4,
    "Эвристика имени": 5,
}

_BIDI_CONTROLS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

class _ScanCancelled(Exception):
    """Internal: raised when the user stops a running scan."""


def _heur(rule_id: str, name: str, severity: str, category: str, reason: str) -> dict:
    return {"id": rule_id, "name": name, "severity": severity, "category": category, "description": reason}


def _add_match(matches: list[dict], rule: dict) -> None:
    rid = rule["id"]
    for existing in matches:
        if existing["rule"] == rid:
            return
    matches.append({
        "rule": rid,
        "name": rule["name"],
        "severity": rule["severity"],
        "category": rule["category"],
        "reason": rule["description"],
    })


def _build_content_regex() -> tuple[re.Pattern[bytes] | None, dict[str, dict], int]:
    parts: list[bytes] = []
    lookup: dict[str, dict] = {}
    max_len = 1
    for rule in sig.CONTENT_RULES:
        for pattern in rule["patterns"]:
            if not pattern:
                continue
            group = f"p{len(lookup)}"
            parts.append(f"(?P<{group}>".encode("ascii") + re.escape(pattern) + b")")
            lookup[group] = rule
            max_len = max(max_len, len(pattern))
    regex = re.compile(b"|".join(parts), re.IGNORECASE) if parts else None
    return regex, lookup, max_len


_CONTENT_RE, _CONTENT_LOOKUP, MAX_PATTERN_LEN = _build_content_regex()
# Fast lower-case prefilter: the full alternation is slow on large binaries, so
# the regex is only executed when at least one pattern literally occurs in the
# window (all patterns are ASCII, for which bytes.lower() matches re.IGNORECASE).
_CONTENT_PREFILTER = tuple(sorted({
    pattern.lower() for rule in sig.CONTENT_RULES for pattern in rule["patterns"] if pattern
}))

_DOUBLE_LURE_RE = re.compile(
    r"\.(" + "|".join(sorted((re.escape(e) for e in sig.DOUBLE_EXTENSION_LURES), key=len, reverse=True)) + r")$",
    re.IGNORECASE,
)

# --- script heuristics (applied to decoded, lower-cased script text) --------
_PS_ENCODED_RE = re.compile(r"(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]{0,300}?-(?:enc|encodedcommand)\b", re.IGNORECASE)
_HIDDEN_RE = re.compile(r"-(?:w(?:indowstyle)?\s+hidden)\b", re.IGNORECASE)
_BYPASS_RE = re.compile(r"-(?:ep|exec(?:utionpolicy)?)\s+(?:bypass|unrestricted)\b", re.IGNORECASE)
_URL_RE = re.compile(r"https?://", re.IGNORECASE)
_DOWNLOAD_RE = re.compile(
    r"downloadstring|downloadfile|invoke-webrequest|start-bitstransfer|urldownloadtofile|"
    r"certutil[^\r\n]{0,80}-urlcache|bitsadmin|msxml2\.xmlhttp|winhttp\.winhttprequest|net\.webclient",
    re.IGNORECASE,
)
_EXEC_RE = re.compile(
    r"invoke-expression|\biex\b|start-process|wscript\.shell|shell\.application|\bexec(?:ute)?\b|"
    r"\.run\b|-encodedcommand\b|-enc\b",
    re.IGNORECASE,
)
_FROMB64_RE = re.compile(r"frombase64string|\batob\s*\(|\bbase64_decode\s*\(", re.IGNORECASE)
_B64_RE = re.compile(r"[a-z0-9+/]{100,}={0,2}", re.IGNORECASE)
_EXEC_PAYLOAD_RE = re.compile(r"invoke-expression|\biex\b|\bstart-process\b|\bexecute\b|\beval\s*\(|\brun\b", re.IGNORECASE)
_AMSI_RE = re.compile(r"amsiinitfailed|amsiutils|amsi_bypass", re.IGNORECASE)
_DEFENSE_OFF_RES = (
    re.compile(
        r"set-mppreference\b[^\r\n]{0,200}-disable(?:realtimemonitoring|antispyware|ioavprotection|behaviormonitoring)",
        re.IGNORECASE,
    ),
    re.compile(r"netsh(?:\.exe)?\s+advfirewall\s+set\s+\S+\s+state\s+off", re.IGNORECASE),
    re.compile(r"sc(?:\.exe)?\s+(?:stop|delete)\s+(?:windefend|wscsvc|mpssvc|sense)\b", re.IGNORECASE),
    re.compile(
        r"reg(?:\.exe)?\s+add\b[^\r\n]{0,200}(?:disableantispyware|disablerealtimemonitoring)[^\r\n]{0,80}\s1\b",
        re.IGNORECASE,
    ),
)
_WIPE_RE = re.compile(
    r"(?:vssadmin(?:\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|wbadmin(?:\.exe)?\s+delete\s+catalog|"
    r"bcdedit(?:\.exe)?\s+[^\r\n]{0,120}recoveryenabled\s+no)",
    re.IGNORECASE,
)


def _base_name(name: str) -> str:
    return name.replace("\\", "/").rsplit("/", 1)[-1]


def _double_extension(name: str) -> tuple[str, str] | None:
    """Return (lure_extension, final_extension) for names like ``report.pdf.exe``."""
    clean = name.strip().rstrip(" .").lower()
    dot = clean.rfind(".")
    if dot <= 0:
        return None
    final_ext = clean[dot + 1:]
    if "." + final_ext not in sig.DANGEROUS_EXTENSIONS:
        return None
    stem = clean[:dot].rstrip(" .")
    match = _DOUBLE_LURE_RE.search(stem)
    if not match:
        return None
    return "." + match.group(1), "." + final_ext


def _has_bidi_controls(name: str) -> bool:
    return any(ch in _BIDI_CONTROLS for ch in name)


def _system_masquerade(path: str, name: str, windows_dir: str) -> bool:
    """True when a system binary name is used outside the Windows directory."""
    if name.lower() not in sig.SYSTEM_FILE_NAMES:
        return False
    if not windows_dir:
        return False
    try:
        root = os.path.normcase(os.path.abspath(windows_dir)).rstrip("\\/")
        candidate = os.path.normcase(os.path.abspath(path))
    except (OSError, ValueError):
        return False
    return not (candidate == root or candidate.startswith(root + os.sep))


def _decode_script_text(data: bytes) -> str:
    """Decode a script (UTF-8/UTF-16/CP1251 tolerant) to lower-case text."""
    if data.startswith(b"\xff\xfe"):
        text = data[2:].decode("utf-16-le", "ignore")
    elif data.startswith(b"\xfe\xff"):
        text = data[2:].decode("utf-16-be", "ignore")
    elif data.startswith(b"\xef\xbb\xbf"):
        text = data[3:].decode("utf-8", "ignore")
    elif len(data) >= 4 and data[1:2] == b"\x00" and data[3:4] == b"\x00":
        text = data.decode("utf-16-le", "ignore")
    else:
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = data.decode("cp1251", "ignore")
    return text.lower()


# ---------------------------------------------------------------------------
# PE parsing and heuristics
# ---------------------------------------------------------------------------

def parse_pe(data: bytes) -> dict | None:
    """Parse the PE headers (DOS, COFF, optional, sections). Return None if not a PE."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew < 0x40 or e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return None
    try:
        machine, nsec, _ts, _psym, _nsym, opt_size, _chars = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
    except struct.error:
        return None
    if nsec <= 0 or nsec > 96 or opt_size < 2 or opt_size > 4096:
        return None
    opt_off = e_lfanew + 24
    if opt_off + opt_size > len(data):
        return None
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic not in (0x10B, 0x20B):
        return None
    entry_point = struct.unpack_from("<I", data, opt_off + 16)[0]
    sec_off = opt_off + opt_size
    if sec_off + nsec * 40 > len(data):
        return None
    sections: list[dict] = []
    for i in range(nsec):
        off = sec_off + i * 40
        raw_name = data[off:off + 8].split(b"\x00", 1)[0]
        name = raw_name.decode("latin-1", "replace").strip()
        virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from("<IIII", data, off + 8)
        characteristics = struct.unpack_from("<I", data, off + 36)[0]
        sections.append({
            "name": name,
            "virtual_size": virtual_size,
            "virtual_address": virtual_address,
            "raw_size": raw_size,
            "raw_pointer": raw_pointer,
            "characteristics": characteristics,
        })
    return {"machine": machine, "is_64": magic == 0x20B, "entry_point": entry_point, "sections": sections}


def _pe_matches(pe: dict, ext: str, matches: list[dict]) -> None:
    sections = pe["sections"]
    names = [s["name"] for s in sections]
    upper = [n.upper() for n in names]

    for label, markers in sig.PACKER_SECTIONS.items():
        hits = [names[i] for i, up in enumerate(upper) if up in markers]
        if hits:
            slug = re.sub(r"[^a-z0-9]+", "_", label.lower()).strip("_")
            _add_match(matches, _heur(
                f"heur:packer:{slug}", f"Упаковка или защита: {label}", "medium", "Эвристика PE",
                f"Секции {', '.join(hits)} характерны для упаковщика/защитника {label}. "
                "Упаковка встречается и в легальных программах — проверьте источник файла.",
            ))

    rwx = [s["name"] for s in sections
           if (s["characteristics"] & 0x80000000) and (s["characteristics"] & 0x20000000)
           and (s["virtual_size"] or s["raw_size"])]
    if rwx:
        _add_match(matches, _heur(
            "heur:pe_rwx", "Исполняемый и записываемый раздел PE (RWX)", "medium", "Эвристика PE",
            f"Разделы {', '.join(rwx)} одновременно помечены как исполняемые и записываемые — "
            "типично для распаковщиков и внедрённого кода.",
        ))

    ep = pe.get("entry_point") or 0
    if ep:
        covered = any(
            s["virtual_address"] <= ep < s["virtual_address"] + max(s["virtual_size"], s["raw_size"])
            for s in sections
        )
        if not covered:
            _add_match(matches, _heur(
                "heur:pe_entry", "Точка входа PE вне секций", "medium", "Эвристика PE",
                f"Точка входа (RVA 0x{ep:X}) не попадает ни в одну секцию — признак упаковки или модификации файла.",
            ))

    if ext not in sig.DANGEROUS_EXTENSIONS:
        shown = f"«{ext}»" if ext else "отсутствует"
        _add_match(matches, _heur(
            "heur:pe_disguised", "Исполняемый PE-код под видом другого файла", "medium", "Эвристика PE",
            f"Содержимое является исполняемым файлом Windows (PE), но расширение {shown} не относится к исполняемым — "
            "файл может быть замаскирован под документ, медиафайл или данные.",
        ))


def _script_matches(text: str, matches: list[dict]) -> None:
    """Heuristic rules for PowerShell, VBScript, JScript, HTA and batch scripts."""
    category = "Эвристика скриптов"
    if _PS_ENCODED_RE.search(text):
        _add_match(matches, _heur(
            "heur:script:encoded_powershell", "Запуск закодированной команды PowerShell", "medium", category,
            "Скрипт запускает PowerShell с закодированной командой (-EncodedCommand) — типичный приём обфускации.",
        ))
    if _HIDDEN_RE.search(text) and _BYPASS_RE.search(text):
        _add_match(matches, _heur(
            "heur:script:hidden_bypass", "Скрытый запуск PowerShell в обход политики", "medium", category,
            "Скрипт запускает PowerShell в скрытом окне и обходит политику выполнения — характерно для вредоносных сценариев.",
        ))
    if _URL_RE.search(text) and _DOWNLOAD_RE.search(text) and _EXEC_RE.search(text):
        _add_match(matches, _heur(
            "heur:script:download_exec", "Загрузка и запуск кода из сети", "medium", category,
            "Скрипт загружает данные из сети и запускает их — проверьте источник и содержимое файла.",
        ))
    if _FROMB64_RE.search(text) and _B64_RE.search(text) and _EXEC_PAYLOAD_RE.search(text):
        _add_match(matches, _heur(
            "heur:script:encoded_payload", "Запуск закодированной полезной нагрузки", "medium", category,
            "Скрипт декодирует Base64 и выполняет полученный код — признак обфускации.",
        ))
    if _AMSI_RE.search(text):
        _add_match(matches, _heur(
            "heur:script:amsi_bypass", "Обход AMSI (проверки сценариев)", "medium", category,
            "Скрипт пытается обойти AMSI — антивирусную проверку сценариев в Windows.",
        ))
    if any(rx.search(text) for rx in _DEFENSE_OFF_RES):
        _add_match(matches, _heur(
            "heur:script:defense_disable", "Отключение средств защиты Windows", "medium", category,
            "Скрипт отключает Microsoft Defender, брандмауэр или службы безопасности Windows.",
        ))
    if _WIPE_RE.search(text):
        _add_match(matches, _heur(
            "heur:script:shadow_delete", "Удаление теневых копий и резервных копий", "medium", category,
            "Скрипт удаляет теневые копии или резервные копии — типичный приём программ-вымогателей.",
        ))


# ---------------------------------------------------------------------------
# Roots: system drive for quick scan, all fixed drives for full scan
# ---------------------------------------------------------------------------

def _windows_dir() -> str:
    return os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"


def system_drive_root() -> str:
    """Root of the drive Windows is installed on (usually ``C:\\``)."""
    drive = (os.environ.get("SystemDrive") or "").strip()
    if not drive:
        drive = os.path.splitdrive(_windows_dir())[0]
    drive = drive.rstrip("\\/")
    if len(drive) >= 2 and drive[1] == ":":
        drive = drive[:2]
    if not re.fullmatch(r"[A-Za-z]:", drive):
        drive = "C:"
    return drive.upper() + "\\"


def _fixed_drive_roots() -> list[str]:
    """All local fixed drives (DRIVE_FIXED = 3), e.g. ``['C:\\', 'D:\\']``."""
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        kernel32.GetLogicalDrives.restype = ctypes.c_uint32
        kernel32.GetDriveTypeW.argtypes = [ctypes.c_wchar_p]
        kernel32.GetDriveTypeW.restype = ctypes.c_uint
        mask = int(kernel32.GetLogicalDrives())
        roots: list[str] = []
        for i in range(26):
            if mask & (1 << i):
                root = f"{chr(65 + i)}:\\"
                if int(kernel32.GetDriveTypeW(root)) == _DRIVE_FIXED:
                    roots.append(root)
        return roots
    except Exception:  # pragma: no cover - only on non-Windows or unusual API failure
        return []


def scan_roots(mode: str = "quick") -> list[str]:
    """Roots scanned in the given mode."""
    if mode == "quick":
        return [system_drive_root()]
    if mode == "full":
        return _fixed_drive_roots() or [system_drive_root()]
    raise ValueError(f"Неизвестный режим сканирования: {mode!r}")


# ---------------------------------------------------------------------------
# Scanner implementation
# ---------------------------------------------------------------------------

class _Scanner:
    def __init__(self, mode: str, zip_enabled: bool, roots: list[str], windows_dir: str,
                 progress: Callable[[dict], None] | None = None,
                 on_threat: Callable[[dict], None] | None = None,
                 cancel: threading.Event | None = None):
        self.mode = mode
        self.zip_enabled = bool(zip_enabled)
        self.roots = list(roots)
        self.windows_dir = windows_dir
        self.progress = progress
        self.on_threat = on_threat
        self.cancel = cancel
        self.threats: list[dict] = []
        self._started = 0.0
        self._last_emit = 0.0
        self._current = ""
        self.stats: dict = {
            "mode": mode,
            "roots": list(roots),
            "zip_enabled": bool(zip_enabled),
            "dirs_scanned": 0,
            "dirs_skipped_reparse": 0,
            "files_seen": 0,
            "files_scanned": 0,
            "files_skipped_filter": 0,
            "files_skipped_size": 0,
            "files_skipped_reparse": 0,
            "errors": 0,
            "bytes_scanned": 0,
            "archives_scanned": 0,
            "archives_with_errors": 0,
            "archive_entries_scanned": 0,
            "archive_entries_filtered": 0,
            "archive_entries_skipped": 0,
            "threats_high": 0,
            "threats_medium": 0,
            "threats_total": 0,
            "duration": 0.0,
            "cancelled": False,
        }

    # -- progress / cancellation / journal ---------------------------------
    def _check_cancel(self) -> None:
        if self.cancel is not None and self.cancel.is_set():
            raise _ScanCancelled()

    def _snapshot(self, phase: str) -> dict:
        st = self.stats
        return {
            "phase": phase,
            "mode": self.mode,
            "zip_enabled": self.zip_enabled,
            "current": self._current,
            "dirs_scanned": st["dirs_scanned"],
            "files_seen": st["files_seen"],
            "files_scanned": st["files_scanned"],
            "archive_entries_scanned": st["archive_entries_scanned"],
            "archives_scanned": st["archives_scanned"],
            "threats_high": st["threats_high"],
            "threats_medium": st["threats_medium"],
            "threats_total": st["threats_total"],
            "bytes_scanned": st["bytes_scanned"],
            "errors": st["errors"],
            "elapsed": round(max(0.0, time.monotonic() - self._started), 2) if self._started else 0.0,
        }

    def _emit_progress(self, phase: str, force: bool = False, current: str | None = None) -> None:
        now = time.monotonic()
        if current is not None:
            self._current = current
        if not force and (now - self._last_emit) < PROGRESS_INTERVAL:
            return
        self._last_emit = now
        if self.progress is None:
            return
        try:
            self.progress(self._snapshot(phase))
        except Exception:  # noqa: BLE001 - a broken callback must not abort the scan
            log.debug("scanner: progress callback failed", exc_info=True)

    def _tick(self, current: str) -> None:
        self._current = current
        if time.monotonic() - self._last_emit >= PROGRESS_INTERVAL:
            self._emit_progress("scan")

    def _emit_threat(self, threat: dict) -> None:
        if self.on_threat is None:
            return
        try:
            self.on_threat(dict(threat))
        except Exception:  # noqa: BLE001
            log.debug("scanner: on_threat callback failed", exc_info=True)

    def _write_journal(self) -> None:
        st = self.stats
        checked = st["files_scanned"] + st["archive_entries_scanned"]
        details = (
            f"режим: {MODE_LABELS.get(self.mode, self.mode)}; проверено файлов: {checked} "
            f"(в ZIP-архивах: {st['archive_entries_scanned']}), архивов: {st['archives_scanned']}; "
            f"угроз: {st['threats_high']}, подозрений: {st['threats_medium']}; "
            f"ошибок доступа: {st['errors']}; длительность: {st['duration']:.1f} с"
        )
        if st["cancelled"]:
            details += "; остановлено пользователем"
        if self.threats:
            shown = "; ".join(f"{t['name']} — {t['location']}" for t in self.threats[:5])
            if len(self.threats) > 5:
                shown += f"; и ещё {len(self.threats) - 5}"
            details += f"; найдено: {shown}"
        try:
            log_action("Сканирование файлов", details, ok=True)
        except Exception:  # noqa: BLE001
            log.exception("scanner: failed to write action journal")

    # -- top-level scan -----------------------------------------------------
    def run(self) -> dict:
        self._started = time.monotonic()
        self._last_emit = 0.0
        self._emit_progress("start", force=True, current="")
        try:
            for root in self.roots:
                self._check_cancel()
                self._walk_root(root)
        except _ScanCancelled:
            self.stats["cancelled"] = True
        self.stats["duration"] = round(time.monotonic() - self._started, 3)
        self.threats.sort(key=lambda t: (SEVERITY_RANK.get(t["severity"], 9), t["location"].lower()))
        self.stats["threats_total"] = len(self.threats)
        phase = "cancelled" if self.stats["cancelled"] else "done"
        self._emit_progress(phase, force=True, current=self._current if self.stats["cancelled"] else "")
        self._write_journal()
        result = dict(self.stats)
        result["roots"] = list(self.roots)
        result["threats"] = [dict(t) for t in self.threats]
        return result

    def _walk_root(self, root: str) -> None:
        stack = [os.path.abspath(root)]
        while stack:
            self._check_cancel()
            current = stack.pop()
            self.stats["dirs_scanned"] += 1
            self._tick(current)
            try:
                it = os.scandir(current)
            except OSError as exc:
                self.stats["errors"] += 1
                log.debug("scanner: cannot open directory %s: %s", current, exc)
                continue
            with it:
                for entry in it:
                    self._check_cancel()
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        self.stats["errors"] += 1
                        continue
                    is_reparse = (
                        bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
                        or stat.S_ISLNK(st.st_mode)
                    )
                    if stat.S_ISDIR(st.st_mode):
                        if is_reparse:
                            self.stats["dirs_skipped_reparse"] += 1
                            continue
                        stack.append(entry.path)
                    elif stat.S_ISREG(st.st_mode):
                        if is_reparse:
                            self.stats["files_skipped_reparse"] += 1
                            continue
                        self.stats["files_seen"] += 1
                        self._handle_file(entry.path, int(st.st_size))

    def _handle_file(self, path: str, size: int) -> None:
        base = os.path.basename(path)
        ext = os.path.splitext(base)[1].lower()
        is_zip = ext == ".zip"

        if self.mode == "quick" and ext not in sig.DANGEROUS_EXTENSIONS and not (self.zip_enabled and is_zip):
            self.stats["files_skipped_filter"] += 1
            self._tick(path)
            return

        scan_plain = self.mode == "full" or ext in sig.DANGEROUS_EXTENSIONS
        if scan_plain:
            if size > MAX_FILE_SCAN_BYTES:
                self.stats["files_skipped_size"] += 1
                # Cheap filename checks still run for huge files (e.g. huge "report.pdf.exe").
                name_only: list[dict] = []
                self._name_checks(base, path, name_only, self.windows_dir, in_archive=False)
                if name_only:
                    self._record_threat(name_only, path=path, location=path, size=size, sha256="")
            else:
                self._scan_plain(path, base, size)

        if self.zip_enabled and is_zip:
            self._scan_zip_file(path)
        self._tick(path)

    def _scan_plain(self, path: str, base: str, size: int) -> None:
        matches: list[dict] = []
        digest = ""
        try:
            with open(path, "rb") as fh:
                self.stats["files_scanned"] += 1
                read_size, digest = self._analyze_reader(fh, base, path, matches, self.windows_dir, in_archive=False)
                self.stats["bytes_scanned"] += read_size
        except OSError as exc:
            self.stats["errors"] += 1
            log.debug("scanner: cannot read file %s: %s", path, exc)
            return
        if matches:
            self._record_threat(matches, path=path, location=path, size=size, sha256=digest)

    # -- content analysis shared by files and archive entries --------------
    def _name_checks(self, base: str, location: str, matches: list[dict], windows_dir: str,
                     in_archive: bool) -> None:
        lower = base.lower()
        for rule in sig.NAME_RULES:
            if any(fnmatchcase(lower, mask) for mask in rule["masks"]):
                _add_match(matches, rule)

        pair = _double_extension(base)
        if pair:
            lure, final = pair
            _add_match(matches, _heur(
                "heur:double_extension", "Двойное расширение", "medium", "Эвристика имени",
                f"Имя файла содержит два расширения — {lure} и {final}: так исполняемые файлы маскируют "
                "под документы, медиафайлы или архивы.",
            ))
        if _has_bidi_controls(base):
            _add_match(matches, _heur(
                "heur:bidi_name", "Невидимые управляющие символы в имени (RLO)", "medium", "Эвристика имени",
                "В имени файла есть управляющие символы направления текста (например, U+202E) — "
                "ими маскируют настоящее расширение.",
            ))
        if lower in sig.SYSTEM_FILE_NAMES and (in_archive or _system_masquerade(location, lower, windows_dir)):
            where = "внутри архива" if in_archive else "вне папки Windows"
            _add_match(matches, _heur(
                "heur:system_masquerade", "Маскировка под системный файл", "medium", "Эвристика имени",
                f"Файл «{base}» носит имя системного компонента Windows, но находится {where} — "
                "проверьте, кто его создал.",
            ))

    def _analyze_reader(self, reader, name: str, location: str, matches: list[dict], windows_dir: str,
                        in_archive: bool) -> tuple[int, str]:
        base = _base_name(name)
        ext = os.path.splitext(base)[1].lower()
        hasher = hashlib.sha256()
        tail = b""
        head = bytearray()
        is_script = ext in sig.SCRIPT_EXTENSIONS
        script = bytearray() if is_script else None
        total = 0

        while True:
            self._check_cancel()
            chunk = reader.read(READ_CHUNK)
            if not chunk:
                break
            total += len(chunk)
            hasher.update(chunk)
            if _CONTENT_RE is not None:
                window = tail + chunk
                low = window.lower()
                if any(pattern in low for pattern in _CONTENT_PREFILTER):
                    for m in _CONTENT_RE.finditer(window):
                        rule = _CONTENT_LOOKUP.get(m.lastgroup or "")
                        if rule is not None:
                            _add_match(matches, rule)
                if MAX_PATTERN_LEN > 1:
                    tail = window[-(MAX_PATTERN_LEN - 1):]
            if len(head) < HEAD_BYTES:
                head.extend(chunk[:HEAD_BYTES - len(head)])
            if script is not None and len(script) < MAX_SCRIPT_BYTES:
                script.extend(chunk[:MAX_SCRIPT_BYTES - len(script)])
            self._tick(location)

        digest = hasher.hexdigest()
        rule = sig.HASH_SIGNATURES.get(digest)
        if rule is not None:
            _add_match(matches, rule)
        self._name_checks(base, location, matches, windows_dir, in_archive)
        pe = parse_pe(bytes(head))
        if pe is not None:
            _pe_matches(pe, ext, matches)
        if script is not None:
            _script_matches(_decode_script_text(bytes(script)), matches)
        return total, digest

    # -- ZIP archives -------------------------------------------------------
    def _scan_zip_file(self, path: str) -> None:
        budget = {"bytes_left": MAX_ZIP_TOTAL_BYTES, "entries_left": MAX_ZIP_ENTRIES}
        try:
            zf = zipfile.ZipFile(path, "r")
        except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, RuntimeError, ValueError) as exc:
            self.stats["archives_with_errors"] += 1
            self.stats["errors"] += 1
            log.debug("scanner: cannot open zip %s: %s", path, exc)
            return
        with zf:
            self.stats["archives_scanned"] += 1
            self._scan_zip(zf, path, "", 0, budget)

    def _scan_zip_bytes(self, data: bytes, top_path: str, rel_prefix: str, depth: int, budget: dict) -> None:
        try:
            zf = zipfile.ZipFile(io.BytesIO(data), "r")
        except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, RuntimeError, ValueError) as exc:
            self.stats["archives_with_errors"] += 1
            self.stats["errors"] += 1
            log.debug("scanner: cannot open nested zip in %s: %s", top_path, exc)
            return
        with zf:
            self.stats["archives_scanned"] += 1
            self._scan_zip(zf, top_path, rel_prefix, depth, budget)

    def _read_zip_member(self, zf: zipfile.ZipFile, info: zipfile.ZipInfo, budget: dict) -> bytes | None:
        if info.flag_bits & 0x1:  # encrypted entry: cannot inspect without a password
            return None
        max_read = min(MAX_ZIP_ENTRY_BYTES, budget["bytes_left"])
        if info.file_size > MAX_ZIP_ENTRY_BYTES or info.file_size > budget["bytes_left"] or max_read <= 0:
            return None
        chunks: list[bytes] = []
        total = 0
        try:
            with zf.open(info, "r") as fh:
                while True:
                    self._check_cancel()
                    chunk = fh.read(min(READ_CHUNK, max_read - total + 1))
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_read:
                        return None
                    chunks.append(chunk)
        except _ScanCancelled:
            raise
        except (RuntimeError, NotImplementedError, zipfile.BadZipFile, zipfile.LargeZipFile, OSError,
                EOFError, ValueError, zlib.error) as exc:
            self.stats["errors"] += 1
            log.debug("scanner: cannot read zip member %s: %s", info.filename, exc)
            return None
        budget["bytes_left"] -= total
        return b"".join(chunks)

    def _scan_zip(self, zf: zipfile.ZipFile, top_path: str, rel_prefix: str, depth: int, budget: dict) -> None:
        for info in zf.infolist():
            self._check_cancel()
            if info.is_dir():
                continue
            normalized = info.filename.replace("\\", "/")
            rel = f"{rel_prefix} → {normalized}" if rel_prefix else normalized
            if budget["entries_left"] <= 0:
                self.stats["archive_entries_skipped"] += 1
                continue
            budget["entries_left"] -= 1
            base = normalized.rsplit("/", 1)[-1]
            ext = os.path.splitext(base)[1].lower()

            if ext == ".zip":
                if depth >= MAX_ZIP_DEPTH:
                    self.stats["archive_entries_skipped"] += 1
                    continue
                data = self._read_zip_member(zf, info, budget)
                if data is None:
                    self.stats["archive_entries_skipped"] += 1
                    continue
                self._scan_zip_bytes(data, top_path, rel, depth + 1, budget)
                continue

            if self.mode == "quick" and ext not in sig.DANGEROUS_EXTENSIONS:
                self.stats["archive_entries_filtered"] += 1
                continue

            data = self._read_zip_member(zf, info, budget)
            if data is None:
                self.stats["archive_entries_skipped"] += 1
                continue

            location = f"{top_path} → {rel}"
            matches: list[dict] = []
            self.stats["archive_entries_scanned"] += 1
            self.stats["bytes_scanned"] += len(data)
            _, digest = self._analyze_reader(io.BytesIO(data), base, location, matches, self.windows_dir, in_archive=True)
            if matches:
                self._record_threat(
                    matches, path=top_path, container=top_path, entry=rel, location=location,
                    size=len(data), sha256=digest,
                )
            self._tick(location)

    # -- aggregation --------------------------------------------------------
    def _record_threat(self, matches: list[dict], *, path: str, location: str, size: int, sha256: str,
                       container: str | None = None, entry: str | None = None) -> None:
        if not matches:
            return
        ordered = sorted(
            matches,
            key=lambda m: (SEVERITY_RANK.get(m["severity"], 9), _CATEGORY_PRIORITY.get(m["category"], 9)),
        )
        primary = ordered[0]
        names: list[str] = []
        reasons: list[str] = []
        rules: list[str] = []
        for m in ordered:
            if m["name"] not in names:
                names.append(m["name"])
            reason = m["reason"]
            if reason not in reasons:
                reasons.append(reason)
            if m["rule"] not in rules:
                rules.append(m["rule"])
        threat = {
            "severity": primary["severity"],
            "severity_ru": SEVERITY_LABELS.get(primary["severity"], primary["severity"]),
            "name": primary["name"],
            "names": names,
            "category": primary["category"],
            "reason": "; ".join(reasons),
            "rules": rules,
            "path": path,
            "container": container,
            "entry": entry,
            "location": location,
            "size": int(size),
            "sha256": sha256,
        }
        self.threats.append(threat)
        if threat["severity"] == "high":
            self.stats["threats_high"] += 1
        else:
            self.stats["threats_medium"] += 1
        self.stats["threats_total"] += 1
        self._emit_threat(threat)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def scan(mode: str = "quick", zip_enabled: bool = True, roots: list[str] | None = None,
         progress: Callable[[dict], None] | None = None,
         on_threat: Callable[[dict], None] | None = None,
         cancel: threading.Event | None = None,
         windows_dir: str | None = None) -> dict:
    """Scan files for malicious content and return a result dictionary.

    Parameters
    ----------
    mode:
        ``"quick"`` (system drive, dangerous extensions) or ``"full"`` (all fixed drives, all files).
    zip_enabled:
        Inspect ``.zip`` archives without extracting them to disk.
    roots:
        Override the directories to scan (used by tests); by default depends on ``mode``.
    progress:
        Called from the worker thread (throttled) with snapshot dictionaries.
    on_threat:
        Called from the worker thread for every aggregated finding.
    cancel:
        ``threading.Event``; setting it stops the scan and returns partial results.
    windows_dir:
        Windows folder used by the "system file outside Windows" heuristic.
    """
    if mode not in MODES:
        raise ValueError(f"Неизвестный режим сканирования: {mode!r}")
    root_list = scan_roots(mode) if roots is None else [os.path.abspath(str(r)) for r in roots]
    scanner = _Scanner(
        mode=mode, zip_enabled=bool(zip_enabled), roots=root_list,
        windows_dir=windows_dir or _windows_dir(), progress=progress, on_threat=on_threat, cancel=cancel,
    )
    return scanner.run()


def analyze_bytes(data: bytes, name: str = "memory.bin", windows_dir: str | None = None,
                  in_archive: bool = False) -> list[dict]:
    """Analyse an in-memory buffer and return the raw matches (no disk writes).

    Useful for tests, for archive entries (``in_archive=True``) and for checking
    signatures without touching the file system.
    """
    scanner = _Scanner(mode="full", zip_enabled=False, roots=[], windows_dir=windows_dir or _windows_dir())
    base = _base_name(name)
    matches: list[dict] = []
    scanner._analyze_reader(io.BytesIO(data), base, name, matches, scanner.windows_dir, in_archive=in_archive)
    return matches


def scan_zip_bytes(data: bytes, name: str = "memory.zip", *, mode: str = "full",
                   windows_dir: str | None = None) -> dict:
    """Inspect an in-memory ZIP archive without writing it to disk.

    Returns a dictionary with ``threats`` and scan statistics.  No action
    journal entry is written.  Used by tests and for checking archives in memory.
    """
    if mode not in MODES:
        raise ValueError(f"Неизвестный режим сканирования: {mode!r}")
    scanner = _Scanner(mode=mode, zip_enabled=True, roots=[], windows_dir=windows_dir or _windows_dir())
    scanner._started = time.monotonic()
    budget = {"bytes_left": MAX_ZIP_TOTAL_BYTES, "entries_left": MAX_ZIP_ENTRIES}
    scanner._scan_zip_bytes(bytes(data), name, "", 0, budget)
    scanner.threats.sort(key=lambda t: (SEVERITY_RANK.get(t["severity"], 9), t["location"].lower()))
    scanner.stats["duration"] = round(time.monotonic() - scanner._started, 3)
    result = dict(scanner.stats)
    result["threats"] = [dict(t) for t in scanner.threats]
    return result
