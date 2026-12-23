"""Built-in Windows utilities, run dialog helper and third-party software launcher.

Third-party utilities are read from the `othersoftware` directory (ported from OtherSoftware.cs).
"""
from __future__ import annotations

import configparser
import re
import shutil
import subprocess
from pathlib import Path

from . import paths, winapi
from .logger import get_logger, log_action

log = get_logger("tools")


WINDOWS_TOOLS: list[dict] = [
    {"id": "taskmgr", "name": "Диспетчер задач", "desc": "Классический диспетчер задач Windows", "cmd": "taskmgr.exe", "category": "Система", "admin": False},
    {"id": "regedit", "name": "Редактор реестра", "desc": "Просмотр и редактирование реестра", "cmd": "regedit.exe", "category": "Система", "admin": False},
    {"id": "msconfig", "name": "Конфигурация системы", "desc": "Параметры загрузки и служб", "cmd": "msconfig.exe", "category": "Система", "admin": False},
    {"id": "msinfo32", "name": "Сведения о системе", "desc": "Подробная информация о компьютере", "cmd": "msinfo32.exe", "category": "Система", "admin": False},
    {"id": "resmon", "name": "Монитор ресурсов", "desc": "Нагрузка ЦП, памяти, диска и сети", "cmd": "resmon.exe", "category": "Система", "admin": False},
    {"id": "perfmon", "name": "Монитор производительности", "desc": "Системный монитор и счётчики", "cmd": "perfmon.exe", "category": "Система", "admin": False},
    {"id": "cmd", "name": "Командная строка", "desc": "cmd.exe", "cmd": "cmd.exe", "category": "Система", "admin": False},
    {"id": "powershell", "name": "PowerShell", "desc": "Windows PowerShell", "cmd": "powershell.exe", "category": "Система", "admin": False},
    {"id": "winver", "name": "Версия Windows", "desc": "Сведения о выпуске и сборке", "cmd": "winver.exe", "category": "Система", "admin": False},

    {"id": "services", "name": "Службы", "desc": "Оснастка управления службами", "cmd": "services.msc", "category": "Управление", "admin": False},
    {"id": "compmgmt", "name": "Управление компьютером", "desc": "Службы, диски, пользователи, журналы", "cmd": "compmgmt.msc", "category": "Управление", "admin": True},
    {"id": "devmgmt", "name": "Диспетчер устройств", "desc": "Драйверы и оборудование", "cmd": "devmgmt.msc", "category": "Управление", "admin": False},
    {"id": "diskmgmt", "name": "Управление дисками", "desc": "Разделы и тома", "cmd": "diskmgmt.msc", "category": "Управление", "admin": True},
    {"id": "eventvwr", "name": "Просмотр событий", "desc": "Журналы Windows", "cmd": "eventvwr.msc", "category": "Управление", "admin": False},
    {"id": "taskschd", "name": "Планировщик заданий", "desc": "Оснастка планировщика задач", "cmd": "taskschd.msc", "category": "Управление", "admin": False},
    {"id": "gpedit", "name": "Редактор групповых политик", "desc": "Локальные групповые политики (Pro/Enterprise)", "cmd": "gpedit.msc", "category": "Управление", "admin": False},
    {"id": "lusrmgr", "name": "Локальные пользователи и группы", "desc": "Учётные записи Windows", "cmd": "lusrmgr.msc", "category": "Управление", "admin": False},
    {"id": "appwiz", "name": "Программы и компоненты", "desc": "Удаление установленных программ", "cmd": "appwiz.cpl", "category": "Управление", "admin": False},
    {"id": "sysdm", "name": "Свойства системы", "desc": "Оборудование, защита, быстродействие", "cmd": "sysdm.cpl", "category": "Управление", "admin": False},
    {"id": "optionalfeatures", "name": "Компоненты Windows", "desc": "Включение и отключение компонентов", "cmd": "optionalfeatures.exe", "category": "Управление", "admin": True},

    {"id": "wf", "name": "Брандмауэр Windows", "desc": "Расширенный монитор безопасности", "cmd": "wf.msc", "category": "Безопасность", "admin": False},
    {"id": "firewall", "name": "Брандмауэр (панель)", "desc": "Основные параметры брандмауэра", "cmd": "firewall.cpl", "category": "Безопасность", "admin": False},
    {"id": "secpol", "name": "Локальная политика безопасности", "desc": "Политики безопасности (Pro/Enterprise)", "cmd": "secpol.msc", "category": "Безопасность", "admin": False},
    {"id": "certmgr", "name": "Сертификаты", "desc": "Хранилище сертификатов пользователя", "cmd": "certmgr.msc", "category": "Безопасность", "admin": False},
    {"id": "mrt", "name": "Средство MSRT", "desc": "Удаление вредоносных программ (Microsoft Safety Scanner / MSRT, если установлено)", "cmd": "mrt.exe", "category": "Безопасность", "admin": True},

    {"id": "ncpa", "name": "Сетевые подключения", "desc": "Адаптеры и их параметры", "cmd": "ncpa.cpl", "category": "Сеть", "admin": False},
    {"id": "inetcpl", "name": "Свойства браузера", "desc": "Параметры сети и Интернета", "cmd": "inetcpl.cpl", "category": "Сеть", "admin": False},
    {"id": "control", "name": "Панель управления", "desc": "Классическая панель управления", "cmd": "control.exe", "category": "Сеть", "admin": False},

    {"id": "rstrui", "name": "Восстановление системы", "desc": "Точки восстановления Windows", "cmd": "rstrui.exe", "category": "Восстановление", "admin": False},
    {"id": "cleanmgr", "name": "Очистка диска", "desc": "Встроенная очистка диска", "cmd": "cleanmgr.exe", "category": "Восстановление", "admin": False},
    {"id": "recoverydrive", "name": "Диск восстановления", "desc": "Создание загрузочной USB-флешки восстановления Windows", "cmd": "RecoveryDrive.exe", "category": "Восстановление", "admin": True},
    {"id": "explorer", "name": "Проводник", "desc": "Открыть проводник Windows", "cmd": "explorer.exe", "category": "Восстановление", "admin": False},
]


def run_tool(tool: dict) -> tuple[bool, str]:
    cmd = tool.get("cmd") or ""
    if not cmd:
        return False, "Не указана команда"
    try:
        winapi.run_command(cmd, as_admin=bool(tool.get("admin")))
        log_action("Запущена утилита", f"{tool.get('name', cmd)} ({cmd})")
        return True, f"Запущено: {tool.get('name', cmd)}"
    except Exception as exc:
        return False, str(exc)


def run_custom_command(command: str, as_admin: bool = False, hidden: bool = False) -> tuple[bool, str]:
    command = (command or "").strip()
    if not command:
        return False, "Введите команду"
    try:
        winapi.run_command(command, as_admin=as_admin, hidden=hidden)
        log_action("Выполнена команда", command)
        return True, "Команда запущена"
    except Exception as exc:
        return False, str(exc)


# ---------------------------------------------------------------------------
# Third-party utilities (othersoftware/<folder>/software.ini)
# ---------------------------------------------------------------------------

def _safe_folder(name: str) -> str:
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]+', "_", name).strip(" .")
    return cleaned or "utility"


def _resolve_path(base: Path, raw: str) -> str:
    raw = os_expand(raw)
    if not raw:
        return ""
    p = Path(raw)
    if not p.is_absolute():
        p = base / raw
        if not p.exists():
            p = paths.app_root() / raw
    return str(p)


def os_expand(value: str) -> str:
    import os

    return os.path.expandvars((value or "").strip().strip('"'))


def list_other_software() -> list[dict]:
    root = paths.othersoftware_dir()
    items: list[dict] = []
    if not root.is_dir():
        return items
    for folder in sorted([d for d in root.iterdir() if d.is_dir()], key=lambda p: p.name.lower()):
        ini = folder / "software.ini"
        if not ini.is_file():
            continue
        parser = configparser.ConfigParser(interpolation=None, strict=False)
        try:
            parser.read(ini, encoding="utf-8-sig")
        except Exception as exc:
            log.debug("software.ini %s: %s", ini, exc)
            continue
        section = None
        for candidate in ("Software", "software", "Utility", "Program", "Info"):
            if parser.has_section(candidate):
                section = candidate
                break
        if section is None:
            for candidate in parser.sections():
                section = candidate
                break
        if section is None:
            continue
        data = parser[section]

        def get(*keys: str) -> str:
            for key in keys:
                for existing in data:
                    if existing.lower() == key.lower():
                        return data.get(existing, "").strip()
            return ""

        name = get("Name", "Title") or folder.name
        path_raw = get("Path", "File", "Executable")
        path = _resolve_path(folder, path_raw)
        args = get("Args", "Arguments")
        admin = get("RunAsAdmin", "Admin").lower() in ("1", "true", "yes", "да")
        items.append(
            {
                "folder": folder.name,
                "name": name,
                "description": get("Description", "Desc"),
                "path": path,
                "path_raw": path_raw,
                "args": args,
                "run_as_admin": admin,
                "exists": bool(path) and Path(path).exists(),
            }
        )
    return items


def add_other_software(name: str, description: str, path: str, args: str = "", run_as_admin: bool = False) -> Path:
    name = (name or "").strip()
    path = (path or "").strip()
    if not name:
        raise ValueError("Укажите название утилиты")
    if not path:
        raise ValueError("Укажите путь к файлу")
    root = paths.othersoftware_dir()
    root.mkdir(parents=True, exist_ok=True)
    folder = root / _safe_folder(name)
    suffix = 2
    while folder.exists():
        folder = root / f"{_safe_folder(name)}_{suffix}"
        suffix += 1
    folder.mkdir(parents=True, exist_ok=True)
    ini = folder / "software.ini"
    content = (
        "[Software]\n"
        f"Name={name}\n"
        f"Description={description.strip()}\n"
        f"Path={path}\n"
        f"Args={args.strip()}\n"
        f"RunAsAdmin={'true' if run_as_admin else 'false'}\n"
    )
    ini.write_text(content, encoding="utf-8")
    log_action("Добавлена сторонняя утилита", f"{name}: {path}")
    return folder


def update_other_software(folder_name: str, name: str, description: str, path: str, args: str, run_as_admin: bool) -> None:
    folder = paths.othersoftware_dir() / folder_name
    if not folder.is_dir():
        raise FileNotFoundError("Утилита не найдена")
    ini = folder / "software.ini"
    content = (
        "[Software]\n"
        f"Name={name.strip()}\n"
        f"Description={description.strip()}\n"
        f"Path={path.strip()}\n"
        f"Args={args.strip()}\n"
        f"RunAsAdmin={'true' if run_as_admin else 'false'}\n"
    )
    ini.write_text(content, encoding="utf-8")
    log_action("Изменена сторонняя утилита", f"{folder_name}: {name}")


def remove_other_software(folder_name: str) -> None:
    folder = paths.othersoftware_dir() / folder_name
    if folder.is_dir():
        shutil.rmtree(folder, ignore_errors=True)
        log_action("Удалена сторонняя утилита", folder_name)


def run_other_software(item: dict) -> tuple[bool, str]:
    path = item.get("path") or ""
    if not path or not Path(path).exists():
        return False, f"Файл не найден: {path or 'путь не указан'}"
    try:
        winapi.run_program(path, item.get("args") or "", as_admin=bool(item.get("run_as_admin")))
        log_action("Запущена сторонняя утилита", f"{item.get('name')} ({path})")
        return True, f"Запущено: {item.get('name')}"
    except Exception as exc:
        return False, str(exc)
