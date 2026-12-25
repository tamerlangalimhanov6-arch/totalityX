"""Autorun locations: registry Run keys, Winlogon, AppInit_DLLs, Startup folders."""
from __future__ import annotations

import os
import re
import shutil
import winreg
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from . import paths, winapi
from .logger import get_logger, log_action
from .registry_acl import acl_unlock_key

log = get_logger("autorun")

VIEW = winreg.KEY_WOW64_64KEY
HIVES = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}

RUN_LOCATIONS: list[tuple[str, str, str, bool]] = [
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run", r"HKLM\...\Run (64-бит)", False),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", r"HKLM\...\RunOnce (64-бит)", False),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", r"HKLM\...\Run (32-бит)", False),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", r"HKLM\...\RunOnce (32-бит)", False),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run", r"HKCU\...\Run", False),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", r"HKCU\...\RunOnce", False),
    ("HKCU", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", r"HKCU\...\Run (32-бит)", False),
    ("HKCU", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", r"HKCU\...\RunOnce (32-бит)", False),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", r"HKLM\...\Policies\Explorer\Run", True),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", r"HKCU\...\Policies\Explorer\Run", True),
]

# Separate autorun categories shown as tabs in the UI (Run / RunOnce / Winlogon / …).
AUTORUN_CATEGORIES: list[tuple[str, str]] = [
    ("run", "Run"),
    ("runonce", "RunOnce"),
    ("winlogon", "Winlogon"),
    ("appinit", "AppInit_DLLs"),
    ("policies", "Политики"),
    ("startup", "Папка автозагрузки"),
]

WINLOGON_PATH = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
APPINIT_PATHS = [
    ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs"),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs"),
]

_SCRIPT_EXT = (".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".bat", ".cmd", ".ps1", ".scr", ".pif", ".com")
_LOLBIN_PATTERNS = [
    (r"powershell(?:\.exe)?[^|]*\s-(?:enc|encodedcommand|e)\b", "PowerShell с закодированной командой"),
    (r"powershell(?:\.exe)?[^|]*\s-w(?:indowstyle)?\s+h(?:idden)?\b", "Скрытый запуск PowerShell"),
    (r"\bmshta(?:\.exe)?\b", "Запуск через mshta.exe"),
    (r"\bwscript(?:\.exe)?\b|\bcscript(?:\.exe)?\b", "Запуск через Windows Script Host"),
    (r"\bregsvr32(?:\.exe)?\b[^|]*/i:http", "Подозрительный вызов regsvr32 с URL"),
    (r"\brundll32(?:\.exe)?\b[^|]*(?:javascript:|url\.dll|pcwutl|advpack|setupapi|zipfldr)", "Подозрительный вызов rundll32"),
    (r"\bcertutil(?:\.exe)?\b[^|]*-urlcache|\bcertutil(?:\.exe)?\b[^|]*-decode", "Загрузка/декодирование через certutil"),
    (r"\bbitsadmin(?:\.exe)?\b[^|]*/transfer", "Загрузка через bitsadmin"),
    (r"\bcurl(?:\.exe)?\b[^|]*https?://|\bcertutil\b[^|]*https?://|\bwget\b[^|]*https?://", "Сетевая загрузка из автозапуска"),
    (r"\bcmd(?:\.exe)?\s*/c\b[^|]*\b(?:start|powershell|wscript|mshta|reg\s+add|schtasks)\b", "Скрытая команда cmd /c"),
]


@dataclass
class AutorunItem:
    name: str
    command: str
    location: str
    kind: str  # registry | winlogon | appinit | startup
    hive: str = ""
    reg_path: str = ""
    value_name: str = ""
    executable: str | None = None
    exists: bool | None = None
    is_default: bool = False
    policy: bool = False
    file_path: str | None = None
    trace: str = ""

    @property
    def category(self) -> str:
        """Return the UI category key: run, runonce, winlogon, appinit, policies or startup."""
        if self.kind == "registry":
            if self.policy:
                return "policies"
            return "runonce" if "runonce" in (self.reg_path or "").lower() else "run"
        if self.kind in ("winlogon", "appinit", "startup"):
            return self.kind
        return "run"


def resolve_executable(command: str) -> str | None:
    if not command:
        return None
    cmd = os.path.expandvars(str(command).strip())
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        candidate = cmd[1:end] if end > 1 else cmd[1:]
    else:
        m = re.match(r"^(.+?\.(?:exe|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|scr|pif|lnk|cpl|msc))(?:\s|$)", cmd, re.IGNORECASE)
        if m:
            candidate = m.group(1)
        else:
            candidate = cmd.split(" ")[0]
    candidate = candidate.strip()
    if not candidate:
        return None
    if not re.match(r"^[A-Za-z]:\\|^\\\\", candidate):
        if candidate.lower().startswith("system32\\") or candidate.lower().startswith("syswow64\\"):
            candidate = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), candidate)
        else:
            found = shutil.which(candidate)
            if found:
                candidate = found
    return candidate


def _autorun_from_reg(hive: str, reg_path: str, label: str, policy: bool = False) -> list[AutorunItem]:
    items: list[AutorunItem] = []
    try:
        with winreg.OpenKey(HIVES[hive], reg_path, 0, winreg.KEY_READ | VIEW) as key:
            idx = 0
            while True:
                try:
                    name, value, _vtype = winreg.EnumValue(key, idx)
                except OSError:
                    break
                idx += 1
                if not name:
                    continue
                command = str(value) if value is not None else ""
                exe = resolve_executable(command)
                exists = os.path.isfile(exe) if exe else None
                items.append(
                    AutorunItem(
                        name=name,
                        command=command,
                        location=label,
                        kind="registry",
                        hive=hive,
                        reg_path=reg_path,
                        value_name=name,
                        executable=exe,
                        exists=exists,
                        policy=policy,
                    )
                )
    except FileNotFoundError:
        pass
    except OSError as exc:
        log.debug("Autorun key %s\\%s: %s", hive, reg_path, exc)
    return items


def get_registry_autoruns() -> list[AutorunItem]:
    items: list[AutorunItem] = []
    for hive, reg_path, label, policy in RUN_LOCATIONS:
        items.extend(_autorun_from_reg(hive, reg_path, label, policy))
    return items


def get_winlogon_autoruns() -> list[AutorunItem]:
    items: list[AutorunItem] = []
    for hive in ("HKLM", "HKCU"):
        try:
            with winreg.OpenKey(HIVES[hive], WINLOGON_PATH, 0, winreg.KEY_READ | VIEW) as key:
                for value_name in ("Shell", "Userinit"):
                    try:
                        raw, _ = winreg.QueryValueEx(key, value_name)
                    except FileNotFoundError:
                        continue
                    raw_str = str(raw)
                    for part in raw_str.split(","):
                        part = part.strip()
                        if not part:
                            continue
                        low = part.lower()
                        is_default = (value_name == "Shell" and low.endswith("explorer.exe")) or (
                            value_name == "Userinit" and low.endswith("userinit.exe")
                        )
                        exe = resolve_executable(part)
                        items.append(
                            AutorunItem(
                                name=value_name,
                                command=part,
                                location=f"{hive}\\...\\Winlogon",
                                kind="winlogon",
                                hive=hive,
                                reg_path=WINLOGON_PATH,
                                value_name=value_name,
                                executable=exe,
                                exists=os.path.isfile(exe) if exe else None,
                                is_default=is_default,
                                trace=raw_str,
                            )
                        )
        except FileNotFoundError:
            continue
        except OSError as exc:
            log.debug("Winlogon read %s: %s", hive, exc)
    return items


def get_appinit_autoruns() -> list[AutorunItem]:
    items: list[AutorunItem] = []
    for hive, reg_path, value_name in APPINIT_PATHS:
        try:
            with winreg.OpenKey(HIVES[hive], reg_path, 0, winreg.KEY_READ | VIEW) as key:
                raw, _ = winreg.QueryValueEx(key, value_name)
        except (FileNotFoundError, OSError):
            continue
        text = str(raw).strip()
        if not text:
            continue
        if "32-бит" not in reg_path:  # label by path
            label = "HKLM\\...\\Windows\\AppInit_DLLs (64-бит)"
        else:
            label = "HKLM\\...\\Windows\\AppInit_DLLs (32-бит)"
        if "WOW6432Node" not in reg_path:
            label = "HKLM\\...\\Windows\\AppInit_DLLs (64-бит)"
        else:
            label = "HKLM\\...\\Windows\\AppInit_DLLs (32-бит)"
        for dll in re.split(r"[\s,]+", text):
            dll = dll.strip()
            if not dll:
                continue
            dilated = os.path.expandvars(dll)
            exists = os.path.isfile(dilated)
            items.append(
                AutorunItem(
                    name=value_name,
                    command=dll,
                    location=label,
                    kind="appinit",
                    hive=hive,
                    reg_path=reg_path,
                    value_name=value_name,
                    executable=dilated,
                    exists=exists,
                )
            )
    return items


def get_startup_autoruns() -> list[AutorunItem]:
    items: list[AutorunItem] = []
    folders = []
    appdata = os.environ.get("APPDATA")
    programdata = os.environ.get("ProgramData")
    if appdata:
        folders.append(("Папка автозагрузки (пользователь)", Path(appdata) / r"Microsoft\Windows\Start Menu\Programs\Startup"))
    if programdata:
        folders.append(("Папка автозагрузки (общая)", Path(programdata) / r"Microsoft\Windows\Start Menu\Programs\StartUp"))
    for label, folder in folders:
        try:
            if not folder.exists():
                continue
            for entry in sorted(folder.iterdir(), key=lambda p: p.name.lower()):
                if not entry.is_file():
                    continue
                if entry.name.lower() in ("desktop.ini", "thumbs.db") or entry.suffix.lower() == ".ini":
                    continue
                items.append(
                    AutorunItem(
                        name=entry.name,
                        command=str(entry),
                        location=label,
                        kind="startup",
                        executable=str(entry),
                        exists=True,
                        file_path=str(entry),
                    )
                )
        except OSError as exc:
            log.debug("Startup folder %s: %s", folder, exc)
    return items


def get_all_autoruns() -> dict[str, list[AutorunItem]]:
    return {
        "registry": get_registry_autoruns(),
        "winlogon": get_winlogon_autoruns() + get_appinit_autoruns(),
        "startup": get_startup_autoruns(),
    }


def get_autoruns_by_category() -> dict[str, list[AutorunItem]]:
    """Read every autorun source and split entries by category (Run, RunOnce, Winlogon, …)."""
    groups: dict[str, list[AutorunItem]] = {key: [] for key, _label in AUTORUN_CATEGORIES}
    items = (
        get_registry_autoruns()
        + get_winlogon_autoruns()
        + get_appinit_autoruns()
        + get_startup_autoruns()
    )
    for item in items:
        groups.setdefault(item.category, []).append(item)
    return groups


def _delete_reg_value(hive: str, reg_path: str, value_name: str) -> None:
    try:
        with winreg.OpenKey(HIVES[hive], reg_path, 0, winreg.KEY_SET_VALUE | VIEW) as key:
            winreg.DeleteValue(key, value_name)
    except FileNotFoundError:
        return
    except OSError:
        acl_unlock_key(hive, reg_path)
        with winreg.OpenKey(HIVES[hive], reg_path, 0, winreg.KEY_SET_VALUE | VIEW) as key:
            winreg.DeleteValue(key, value_name)


def remove_autorun(item: AutorunItem) -> tuple[bool, str]:
    """Remove an autorun entry. Startup files are moved to quarantine instead of deleted."""
    try:
        if item.kind == "registry":
            _delete_reg_value(item.hive, item.reg_path, item.value_name)
            detail = f"{item.location} → {item.name}"
        elif item.kind == "winlogon":
            with winreg.OpenKey(HIVES[item.hive], item.reg_path, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE | VIEW) as key:
                try:
                    raw, vtype = winreg.QueryValueEx(key, item.value_name)
                except FileNotFoundError:
                    raw, vtype = "", winreg.REG_SZ
                parts = [p.strip() for p in str(raw).split(",") if p.strip()]
                target = item.command.strip().lower()
                kept = [p for p in parts if p.lower() != target]
                winreg.SetValueEx(key, item.value_name, 0, vtype or winreg.REG_SZ, ", ".join(kept))
            detail = f"{item.location} → {item.value_name}: {item.command}"
        elif item.kind == "appinit":
            with winreg.OpenKey(HIVES[item.hive], item.reg_path, 0, winreg.KEY_SET_VALUE | VIEW) as key:
                winreg.SetValueEx(key, item.value_name, 0, winreg.REG_SZ, "")
            detail = f"{item.location} → {item.name}: {item.command}"
        elif item.kind == "startup":
            src = Path(item.file_path or item.command)
            if not src.exists():
                return True, "Файл уже отсутствует"
            qdir = paths.quarantine_dir() / f"autorun_{datetime.now():%Y%m%d_%H%M%S}"
            qdir.mkdir(parents=True, exist_ok=True)
            dest = qdir / src.name
            shutil.move(str(src), str(dest))
            detail = f"{item.location} → {src.name} (перемещено в карантин: {dest})"
        else:
            return False, "Неизвестный тип автозапуска"
        log_action("Удалён автозапуск", detail)
        log.info("Autorun removed: %s", detail)
        return True, "Удалено"
    except Exception as exc:
        log.exception("Failed to remove autorun %s", item)
        log_action("Удаление автозапуска", f"{item.location} → {item.name}: ошибка {exc}", ok=False)
        return False, str(exc)


def _temp_dir_markers() -> list[str]:
    """Directory prefixes (lower-case, backslash-terminated) treated as temporary/user locations."""
    markers: list[str] = []
    for name in ("TEMP", "TMP"):
        value = (os.environ.get(name) or "").strip().lower().rstrip("\\/")
        if value:
            markers.append(value + "\\")
    markers.extend(
        [
            "\\windows\\temp\\",
            "\\appdata\\local\\temp\\",
            "\\users\\public\\",
            "\\downloads\\",
            "\\programdata\\",
        ]
    )
    return markers


def autorun_risk(item: AutorunItem) -> tuple[str | None, list[str]]:
    """Heuristic risk assessment. Returns (severity, [reasons])."""
    high: list[str] = []
    medium: list[str] = []
    command = item.command or ""
    low = command.lower()
    exe = (item.executable or "").lower().replace("/", "\\")

    if item.kind == "registry" and item.policy:
        medium.append("Автозапуск через политики (Policies\\Explorer\\Run)")
    if item.kind == "winlogon" and not item.is_default:
        high.append(f"Нестандартная запись в Winlogon ({item.value_name})")
    if item.kind == "appinit":
        high.append("Загрузка DLL через AppInit_DLLs")
    if item.kind == "startup" and Path(item.file_path or "").suffix.lower() in _SCRIPT_EXT:
        high.append("Сценарий в папке автозагрузки")

    for pattern, reason in _LOLBIN_PATTERNS:
        if re.search(pattern, command, re.IGNORECASE):
            high.append(reason)
            break

    ext = Path(exe).suffix.lower() if exe else ""
    if item.kind == "registry" and ext in _SCRIPT_EXT:
        medium.append(f"Запуск сценария ({ext}) из реестра")

    for marker in _temp_dir_markers():
        if marker in exe:
            medium.append("Файл расположен во временной или пользовательской папке")
            break

    if item.kind in ("registry", "winlogon", "startup") and item.exists is False:
        medium.append("Исполняемый файл не найден")

    if high:
        return "high", high + medium
    if medium:
        return "medium", medium
    return None, []
