"""File type associations (HKCR): listing, editing, backup and restore.

Ported from SimpleUnlocker's Associations.cs (GPL-2.0) and extended with backups.
"""
from __future__ import annotations

import json
import winreg
from datetime import datetime
from pathlib import Path

from . import paths
from .logger import get_logger, log_action

log = get_logger("associations")

VIEW = winreg.KEY_WOW64_64KEY
HKCR = winreg.HKEY_CLASSES_ROOT


def _default_value(root, path: str) -> str:
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_READ | VIEW) as key:
            value, _ = winreg.QueryValueEx(key, "")
            return str(value) if value is not None else ""
    except (FileNotFoundError, OSError):
        return ""


def _set_default(root, path: str, value: str, vtype: int = winreg.REG_SZ) -> None:
    with winreg.CreateKeyEx(root, path, 0, winreg.KEY_SET_VALUE | VIEW) as key:
        winreg.SetValueEx(key, "", 0, vtype, value)


def _read_command(progid: str, ext: str) -> tuple[str, str]:
    """Return (command, command_key_path) trying the ProgID first, then the extension."""
    candidates = []
    if progid:
        candidates.append((rf"{progid}\shell\open\command", progid))
    candidates.append((rf"{ext}\shell\open\command", ext))
    for rel, _owner in candidates:
        cmd = _default_value(HKCR, rel)
        if cmd:
            return cmd, rel
    return "", (rf"{progid}\shell\open\command" if progid else rf"{ext}\shell\open\command")


def _describe(ext: str, progid: str) -> str:
    if progid:
        desc = _default_value(HKCR, progid)
        if desc:
            return desc
    desc = _default_value(HKCR, ext)
    if desc and not desc.startswith("."):
        return desc
    if progid:
        return progid
    return ""


def list_associations() -> list[dict]:
    """Enumerate file extensions and their associations from HKCR."""
    extensions: list[str] = []
    try:
        with winreg.OpenKey(HKCR, "", 0, winreg.KEY_READ | VIEW) as root:
            idx = 0
            while True:
                try:
                    name = winreg.EnumKey(root, idx)
                except OSError:
                    break
                idx += 1
                if name.startswith(".") and len(name) > 1:
                    extensions.append(name)
    except OSError as exc:
        log.warning("Cannot enumerate HKCR: %s", exc)
        return []
    result: list[dict] = []
    for ext in extensions:
        progid = _default_value(HKCR, ext)
        if progid.startswith("."):
            progid = ""
        desc = _describe(ext, progid)
        command, command_key = _read_command(progid, ext)
        result.append(
            {
                "ext": ext,
                "progid": progid,
                "description": desc,
                "command": command,
                "command_key": command_key,
            }
        )
    result.sort(key=lambda a: a["ext"].lower())
    return result


def set_association(ext: str, progid: str) -> tuple[bool, str]:
    """Change the default ProgID for an extension."""
    progid = progid.strip()
    if not progid:
        return False, "Укажите ProgID"
    try:
        with winreg.CreateKeyEx(HKCR, ext, 0, winreg.KEY_SET_VALUE | VIEW) as key:
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, progid)
        log_action("Изменена ассоциация", f"{ext} → {progid}")
        return True, "Ассоциация обновлена"
    except PermissionError:
        return False, "Нет прав: запустите totalityX от имени администратора"
    except OSError as exc:
        return False, str(exc)


def set_command(ext: str, progid: str, command: str) -> tuple[bool, str]:
    """Set the shell\\open\\command default value for a file type."""
    command = command.strip()
    if not command:
        return False, "Команда не может быть пустой"
    rel = rf"{progid}\shell\open\command" if progid else rf"{ext}\shell\open\command"
    try:
        _set_default(HKCR, rel, command)
        log_action("Изменена команда открытия", f"{ext}: {command}")
        return True, "Команда обновлена"
    except PermissionError:
        return False, "Нет прав: запустите totalityX от имени администратора"
    except OSError as exc:
        return False, str(exc)


def set_description(ext: str, progid: str, description: str) -> tuple[bool, str]:
    description = description.strip()
    if not progid:
        return False, "У расширения не задан ProgID — сначала назначьте ProgID"
    try:
        _set_default(HKCR, progid, description)
        log_action("Изменено описание типа файлов", f"{ext} ({progid}): {description}")
        return True, "Описание обновлено"
    except PermissionError:
        return False, "Нет прав: запустите totalityX от имени администратора"
    except OSError as exc:
        return False, str(exc)


def backup_associations() -> Path:
    data = list_associations()
    target = paths.backups_dir() / f"associations_{datetime.now():%Y%m%d_%H%M%S}.json"
    target.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    log_action("Резервная копия ассоциаций", f"{target.name} ({len(data)} расширений)")
    return target


def list_backups() -> list[Path]:
    directory = paths.backups_dir()
    if not directory.exists():
        return []
    return sorted(directory.glob("associations_*.json"), key=lambda p: p.stat().st_mtime, reverse=True)


def restore_backup(path) -> tuple[int, int, list[str]]:
    """Restore associations from a backup file. Returns (restored, failed, errors)."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("Некорректный формат файла резервной копии")
    restored = 0
    failed = 0
    errors: list[str] = []
    for item in data:
        ext = str(item.get("ext") or "").strip()
        if not ext.startswith("."):
            continue
        progid = str(item.get("progid") or "").strip()
        description = str(item.get("description") or "").strip()
        command = str(item.get("command") or "").strip()
        try:
            if progid:
                _set_default(HKCR, ext, progid)
                if description:
                    _set_default(HKCR, progid, description)
                if command:
                    _set_default(HKCR, rf"{progid}\shell\open\command", command)
            if command and not progid:
                _set_default(HKCR, rf"{ext}\shell\open\command", command)
            restored += 1
        except Exception as exc:
            failed += 1
            if len(errors) < 8:
                errors.append(f"{ext}: {exc}")
    log_action(
        "Восстановление ассоциаций",
        f"{Path(path).name}: восстановлено {restored}, ошибок {failed}",
        ok=failed == 0,
    )
    return restored, failed, errors
