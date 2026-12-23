"""Windows policy restrictions: definitions, scanning and unlocking.

The base rule list is derived from SimpleUnlocker (GPL-2.0, theDesConnet) and extended.
"""
from __future__ import annotations

import base64
import json
import re
import winreg
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from . import paths, winapi
from .logger import get_logger, log_action
from .registry_acl import acl_unlock_key

log = get_logger("restrictions")

VIEW = winreg.KEY_WOW64_64KEY
HIVES = {
    "HKLM": winreg.HKEY_LOCAL_MACHINE,
    "HKCU": winreg.HKEY_CURRENT_USER,
    "HKCR": winreg.HKEY_CLASSES_ROOT,
    "HKU": winreg.HKEY_USERS,
}
HIVE_FULL = {
    "HKLM": "HKEY_LOCAL_MACHINE",
    "HKCU": "HKEY_CURRENT_USER",
    "HKCR": "HKEY_CLASSES_ROOT",
    "HKU": "HKEY_USERS",
}
_HIVE_FROM_CSHARP = {
    0x80000000: "HKCR",
    0x80000001: "HKCU",
    0x80000002: "HKLM",
    0x80000003: "HKU",
    0x80000005: "HKLM",
}
_HIVE_FROM_NAME = {
    "hkcr": "HKCR", "classesroot": "HKCR", "hkey_classes_root": "HKCR",
    "hkcu": "HKCU", "currentuser": "HKCU", "hkey_current_user": "HKCU",
    "hklm": "HKLM", "localmachine": "HKLM", "hkey_local_machine": "HKLM",
    "hku": "HKU", "users": "HKU", "hkey_users": "HKU",
}


@dataclass
class BasicRestriction:
    rid: str
    hives: tuple[str, ...]
    key: str
    name: str
    description: str
    disable_value: int = 0


@dataclass
class Restriction:
    kind: str  # basic | disallow | debugger | scancode | custom
    name: str
    description: str
    key: str
    hive: str | None = None
    hives: list[str] = field(default_factory=list)
    disable_value: int | None = 0
    value_data: object = None
    source_file: str | None = None
    rid: str | None = None

    @property
    def location(self) -> str:
        hives = [self.hive] if self.hive else list(self.hives or [])
        if not hives:
            return self.key
        return " | ".join(f"{h}\\{self.key}" for h in hives)

    @property
    def kind_label(self) -> str:
        return {
            "basic": "Политика",
            "disallow": "DisallowRun",
            "debugger": "Debugger (IFEO)",
            "scancode": "Scancode Map",
            "custom": "Кастомное",
        }.get(self.kind, self.kind)


@dataclass
class CustomRule:
    file: str
    hives: list[str]
    key: str
    name: str
    description: str
    disable_value: int | None

    @property
    def location(self) -> str:
        return " | ".join(f"{h}\\{self.key}" for h in self.hives)


P = r"Software\Microsoft\Windows\CurrentVersion\Policies"
B = r"Software\Policies\Microsoft"

BASIC_RESTRICTIONS: list[BasicRestriction] = [
    BasicRestriction("disable_taskmgr", ("HKCU", "HKLM"), P + r"\System", "DisableTaskMgr", "Блокировка диспетчера задач"),
    BasicRestriction("disable_regedit", ("HKCU", "HKLM"), P + r"\System", "DisableRegistryTools", "Блокировка редактора реестра"),
    BasicRestriction("disable_cmd", ("HKCU", "HKLM"), B + r"\Windows\System", "DisableCMD", "Блокировка командной строки"),
    BasicRestriction("restrict_mmc", ("HKCU",), B + r"\MMC", "RestrictToPermittedSnapins", "Блокировка оснасток MMC"),
    BasicRestriction("no_control_panel", ("HKCU",), P + r"\Explorer", "NoControlPanel", "Блокировка панели управления и параметров Windows"),
    BasicRestriction("no_run", ("HKCU",), P + r"\Explorer", "NoRun", "Блокировка окна «Выполнить»"),
    BasicRestriction("no_view_on_drive", ("HKCU", "HKLM"), P + r"\Explorer", "NoViewOnDrive", "Блокировка доступа к диску из проводника"),
    BasicRestriction("no_drives", ("HKCU", "HKLM"), P + r"\Explorer", "NoDrives", "Скрытие диска из проводника"),
    BasicRestriction("no_find", ("HKCU",), P + r"\Explorer", "NoFind", "Блокировка поиска в меню «Пуск»"),
    BasicRestriction("no_view_context_menu", ("HKCU",), P + r"\Explorer", "NoViewContextMenu", "Блокировка контекстного меню"),
    BasicRestriction("no_folder_options", ("HKCU",), P + r"\Explorer", "NoFolderOptions", "Блокировка настройки папок"),
    BasicRestriction("no_security_tab", ("HKCU",), P + r"\Explorer", "NoSecurityTab", "Блокировка вкладки «Безопасность»"),
    BasicRestriction("no_file_menu", ("HKCU",), P + r"\Explorer", "NoFileMenu", "Скрытие меню «Файл»"),
    BasicRestriction("no_close", ("HKCU",), P + r"\Explorer", "NoClose", "Блокировка выключения компьютера через «Пуск»"),
    BasicRestriction("no_common_groups", ("HKCU",), P + r"\Explorer", "NoCommonGroups", "Скрытие общих разделов из меню «Пуск»"),
    BasicRestriction("no_logoff_menu", ("HKCU",), P + r"\Explorer", "StartMenuLogOff", "Скрытие выхода из системы в меню «Пуск»"),
    BasicRestriction("no_changing_wallpaper", ("HKCU",), P + r"\ActiveDesktop", "NoChangingWallPaper", "Запрет на смену обоев"),
    BasicRestriction("no_win_keys", ("HKCU",), P + r"\Explorer", "NoWinKeys", "Отключение горячих клавиш Windows"),
    BasicRestriction("no_set_taskbar", ("HKCU",), P + r"\Explorer", "NoSetTaskbar", "Запрет на изменение панели задач и меню «Пуск»"),
    BasicRestriction("disable_lock_workstation", ("HKCU",), P + r"\System", "DisableLockWorkstation", "Предотвращение блокировки системы пользователем"),
    BasicRestriction("disable_change_password", ("HKCU",), P + r"\System", "DisableChangePassword", "Запрет на смену пароля"),
    BasicRestriction("no_tray_context_menu", ("HKCU",), P + r"\Explorer", "NoTrayContextMenu", "Запрет контекстного меню панели задач"),
    BasicRestriction("deny_mach_gp", ("HKLM",), B + r"\Windows\System", "DenyUsersFromMachGP", "Пользователи не смогут обновлять групповую политику компьютера"),
    BasicRestriction("hide_power_options", ("HKLM",), P + r"\Explorer", "HidePowerOptions", "Скрытие команд питания в меню «Пуск»"),
    BasicRestriction("no_start_context_menus", ("HKLM", "HKCU"), B + r"\Windows\Explorer", "DisableContextMenusInStart", "Запрет контекстных меню в меню «Пуск»"),
    BasicRestriction("disable_system_restore", ("HKLM",), r"Software\Policies\Microsoft\Windows NT\SystemRestore", "DisableSR", "Отключение восстановления системы"),
    BasicRestriction("disable_restore_config", ("HKLM",), r"Software\Policies\Microsoft\Windows NT\SystemRestore", "DisableConfig", "Отключение настройки защиты системы"),
    BasicRestriction("no_logoff", ("HKCU",), P + r"\Explorer", "NoLogoff", "Блокировка выхода из системы"),
    # --- extended by totalityX ---
    BasicRestriction("no_desktop", ("HKCU",), P + r"\Explorer", "NoDesktop", "Скрытие всех значков рабочего стола"),
    BasicRestriction("disable_msi", ("HKCU", "HKLM"), B + r"\Windows\Installer", "DisableMSI", "Блокировка установки программ (Windows Installer)"),
]


# ---------------------------------------------------------------------------
# Low level registry helpers
# ---------------------------------------------------------------------------


def read_value(hive: str, key_path: str, name: str = "") -> tuple[object, int | None]:
    try:
        with winreg.OpenKey(HIVES[hive], key_path, 0, winreg.KEY_READ | VIEW) as key:
            value, vtype = winreg.QueryValueEx(key, name)
            return value, vtype
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        log.debug("read_value %s\\%s [%s]: %s", hive, key_path, name, exc)
        return None, None


def value_as_int(value) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip(), 0)
        except Exception:
            return None
    if isinstance(value, (bytes, bytearray)):
        try:
            return int.from_bytes(bytes(value)[:8], "little")
        except Exception:
            return None
    return None


def is_value_active(value, disable_value) -> bool:
    if value is None:
        return False
    if disable_value is None:
        return True
    iv = value_as_int(value)
    dv = value_as_int(disable_value)
    if iv is not None and dv is not None:
        return iv != dv
    if isinstance(value, str):
        return value.strip() not in ("", "0")
    if isinstance(value, (bytes, bytearray)):
        return any(value)
    return bool(value)


def _unlock_one(hive: str, r: Restriction, delete: bool) -> None:
    access = winreg.KEY_READ | winreg.KEY_SET_VALUE | VIEW
    with winreg.OpenKey(HIVES[hive], r.key, 0, access) as key:
        if delete:
            try:
                winreg.DeleteValue(key, r.name)
            except FileNotFoundError:
                pass
        else:
            dv = r.disable_value if r.disable_value is not None else 0
            if isinstance(dv, int):
                winreg.SetValueEx(key, r.name, 0, winreg.REG_DWORD, dv & 0xFFFFFFFF)
            else:
                winreg.SetValueEx(key, r.name, 0, winreg.REG_SZ, str(dv))


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------


def scan_basic() -> list[Restriction]:
    found: list[Restriction] = []
    for b in BASIC_RESTRICTIONS:
        for hive in b.hives:
            value, _ = read_value(hive, b.key, b.name)
            if value is not None and is_value_active(value, b.disable_value):
                found.append(
                    Restriction(
                        kind="basic",
                        rid=b.rid,
                        name=b.name,
                        description=b.description,
                        key=b.key,
                        hive=hive,
                        disable_value=b.disable_value,
                        value_data=value,
                    )
                )
    return found


def scan_disallow_run() -> list[Restriction]:
    found: list[Restriction] = []
    key_path = P + r"\Explorer\DisallowRun"
    for hive in ("HKCU", "HKLM"):
        try:
            with winreg.OpenKey(HIVES[hive], key_path, 0, winreg.KEY_READ | VIEW) as key:
                idx = 0
                while True:
                    try:
                        name, value, _vtype = winreg.EnumValue(key, idx)
                    except OSError:
                        break
                    idx += 1
                    found.append(
                        Restriction(
                            kind="disallow",
                            name=name,
                            description=f'Блокировка приложения "{value}" [DisallowRun]',
                            key=key_path,
                            hive=hive,
                            disable_value=None,
                            value_data=value,
                        )
                    )
        except FileNotFoundError:
            continue
        except OSError as exc:
            log.debug("DisallowRun scan %s: %s", hive, exc)
    return found


def scan_debugger_apps() -> list[Restriction]:
    found: list[Restriction] = []
    roots = [
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    ]
    for root in roots:
        try:
            with winreg.OpenKey(HIVES["HKLM"], root, 0, winreg.KEY_READ | VIEW) as base:
                idx = 0
                subkeys: list[str] = []
                while True:
                    try:
                        subkeys.append(winreg.EnumKey(base, idx))
                    except OSError:
                        break
                    idx += 1
        except FileNotFoundError:
            continue
        except OSError as exc:
            log.debug("IFEO scan %s: %s", root, exc)
            continue
        for sub in subkeys:
            full = root + "\\" + sub
            value, _ = read_value("HKLM", full, "Debugger")
            if value:
                found.append(
                    Restriction(
                        kind="debugger",
                        name="Debugger",
                        description=f'Обнаружен дебаггер приложения "{sub}" ({value}) [Debugger]',
                        key=full,
                        hive="HKLM",
                        disable_value=None,
                        value_data=value,
                    )
                )
    return found


def scan_scancode_map() -> list[Restriction]:
    key_path = r"SYSTEM\CurrentControlSet\Control\Keyboard Layout"
    value, _ = read_value("HKLM", key_path, "Scancode Map")
    if value is None:
        return []
    return [
        Restriction(
            kind="scancode",
            name="Scancode Map",
            description="Scancode Map — ключ реестра, который переназначает или отключает клавиши.",
            key=key_path,
            hive="HKLM",
            disable_value=None,
            value_data=value,
        )
    ]


def _normalize_hive(raw) -> str | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return _HIVE_FROM_CSHARP.get(raw & 0xFFFFFFFF) or _HIVE_FROM_CSHARP.get(raw)
    if isinstance(raw, str):
        s = raw.strip().lower()
        if s in _HIVE_FROM_NAME:
            return _HIVE_FROM_NAME[s]
        try:
            num = int(s, 0)
            return _HIVE_FROM_CSHARP.get(num & 0xFFFFFFFF) or _HIVE_FROM_CSHARP.get(num)
        except Exception:
            return None
    return None


def parse_rule_text(text: str) -> dict | None:
    """Parse either a totalityX .rsu or a legacy SimpleUnlocker .rsu JSON."""
    try:
        raw = json.loads(text)
    except Exception:
        return None
    if not isinstance(raw, dict):
        return None
    if "RestrictionKey" in raw:
        key = str(raw.get("RestrictionKey") or "").strip().strip("\\")
        name = str(raw.get("RestrictionName") or "").strip()
        desc = str(raw.get("RestrictionDescription") or name).strip()
        hives_raw = raw.get("RestrictionHive") or []
        if not isinstance(hives_raw, list):
            hives_raw = [hives_raw]
        hives = []
        for h in hives_raw:
            norm = _normalize_hive(h)
            if norm and norm not in hives:
                hives.append(norm)
        disable_value = raw.get("DisableValue")
        if isinstance(disable_value, bool):
            disable_value = int(disable_value)
        elif isinstance(disable_value, str):
            try:
                disable_value = int(disable_value, 0)
            except Exception:
                disable_value = None
        elif not isinstance(disable_value, int):
            disable_value = None
    else:
        key = str(raw.get("key") or "").strip().strip("\\")
        name = str(raw.get("name") or "").strip()
        desc = str(raw.get("description") or name).strip()
        hives_raw = raw.get("hives", raw.get("hive", []))
        if isinstance(hives_raw, str):
            hives_raw = [hives_raw]
        hives = []
        for h in hives_raw or []:
            norm = _normalize_hive(h)
            if norm and norm not in hives:
                hives.append(norm)
        disable_value = raw.get("disable_value")
        if disable_value is not None and not isinstance(disable_value, int):
            try:
                disable_value = int(disable_value, 0)
            except Exception:
                disable_value = None
    if not key or not name or not hives:
        return None
    return {"hives": hives, "key": key, "name": name, "description": desc or name, "disable_value": disable_value}


def list_custom_rules() -> list[CustomRule]:
    rules: list[CustomRule] = []
    directory = paths.restrictions_dir()
    if not directory.exists():
        return rules
    for file in sorted(directory.glob("*.rsu")):
        try:
            parsed = parse_rule_text(file.read_text(encoding="utf-8-sig", errors="replace"))
        except Exception:
            parsed = None
        if parsed:
            rules.append(CustomRule(file=file.name, **parsed))
    return rules


def scan_custom() -> list[Restriction]:
    found: list[Restriction] = []
    for rule in list_custom_rules():
        for hive in rule.hives:
            value, _ = read_value(hive, rule.key, rule.name)
            if value is not None and is_value_active(value, rule.disable_value):
                found.append(
                    Restriction(
                        kind="custom",
                        name=rule.name,
                        description=f"{rule.description} [Кастомное ограничение]",
                        key=rule.key,
                        hive=hive,
                        disable_value=rule.disable_value,
                        value_data=value,
                        source_file=rule.file,
                    )
                )
    return found


def scan_restrictions(include_custom: bool = True) -> list[Restriction]:
    result: list[Restriction] = []
    result.extend(scan_basic())
    result.extend(scan_disallow_run())
    result.extend(scan_debugger_apps())
    result.extend(scan_scancode_map())
    if include_custom:
        result.extend(scan_custom())
    return result


# ---------------------------------------------------------------------------
# Custom rules management
# ---------------------------------------------------------------------------


def _safe_filename(name: str) -> str:
    cleaned = re.sub(r"[^\w\-. ()]+", "_", name, flags=re.UNICODE).strip(" .")
    return cleaned or "rule"


def add_custom_restriction(hives, key: str, name: str, description: str, disable_value: int | None) -> Path:
    if isinstance(hives, str):
        hives = [hives]
    hives_norm = []
    for h in hives:
        norm = _normalize_hive(h)
        if not norm:
            raise ValueError(f"Неизвестная ветка реестра: {h}")
        if norm not in hives_norm:
            hives_norm.append(norm)
    key = (key or "").strip().strip("\\")
    name = (name or "").strip()
    if not hives_norm:
        raise ValueError("Выберите хотя бы одну ветку реестра")
    if not key:
        raise ValueError("Укажите путь к разделу реестра")
    if not name:
        raise ValueError("Укажите имя параметра")
    payload = {
        "format": "totalityX-rsu-1",
        "hives": hives_norm,
        "key": key,
        "name": name,
        "description": (description or name).strip(),
        "disable_value": disable_value,
    }
    directory = paths.restrictions_dir()
    directory.mkdir(parents=True, exist_ok=True)
    file = directory / f"{_safe_filename(name)}.rsu"
    file.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    log_action("Создано кастомное правило", f"{name} — {', '.join(hives_norm)}\\{key}")
    return file


def delete_custom_rule(file_name: str) -> None:
    target = paths.restrictions_dir() / file_name
    if target.exists():
        target.unlink()
    log_action("Удалено кастомное правило", file_name)


# ---------------------------------------------------------------------------
# Unlocking
# ---------------------------------------------------------------------------


def unlock_restriction(r: Restriction, mode: str = "auto") -> tuple[bool, str]:
    """Unlock one restriction. mode: auto | delete | set."""
    if mode == "delete":
        delete = True
    elif mode == "set":
        delete = False
    else:
        delete = not (r.kind == "custom" and r.disable_value is not None)
    hives = [r.hive] if r.hive else list(r.hives or [])
    if not hives:
        return False, "Не указана ветка реестра"
    errors: list[str] = []
    for hive in hives:
        try:
            _unlock_one(hive, r, delete)
        except FileNotFoundError:
            pass  # key/value already absent
        except OSError as exc:
            try:
                acl_unlock_key(hive, r.key)
                _unlock_one(hive, r, delete)
            except Exception as exc2:
                log.warning("Unlock failed for %s\\%s [%s]: %s", hive, r.key, r.name, exc2)
                errors.append(f"{hive}\\{r.key}\\{r.name}: {exc2 or exc}")
    ok = not errors
    log_action(
        "Снятие ограничения",
        f"{r.kind_label}: {r.name} ({', '.join(hives)}\\{r.key})",
        ok=ok,
    )
    return ok, ("Готово" if ok else "; ".join(errors))


def backup_restrictions(restrictions: list[Restriction]) -> Path | None:
    """Save found restriction values to JSON so they can be restored manually."""
    if not restrictions:
        return None

    def _safe(v):
        if isinstance(v, (bytes, bytearray)):
            return {"b64": base64.b64encode(bytes(v)).decode("ascii")}
        if isinstance(v, list):
            return [_safe(i) for i in v]
        return v

    items = [
        {
            "kind": r.kind,
            "hive": r.hive,
            "hives": list(r.hives or []),
            "key": r.key,
            "name": r.name,
            "description": r.description,
            "disable_value": r.disable_value,
            "value": _safe(r.value_data),
        }
        for r in restrictions
    ]
    target = paths.backups_dir() / f"restrictions_{datetime.now():%Y%m%d_%H%M%S}.json"
    target.write_text(json.dumps(items, ensure_ascii=False, indent=2), encoding="utf-8")
    log_action("Резервная копия ограничений", f"{target.name} ({len(items)} шт.)")
    return target


def open_in_regedit(r: Restriction) -> None:
    """Open regedit positioned at the restriction key."""
    import subprocess

    hive = r.hive or (r.hives[0] if r.hives else "HKLM")
    full = f"{HIVE_FULL.get(hive, 'HKEY_LOCAL_MACHINE')}\\{r.key}"
    try:
        with winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Applets\Regedit",
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            winreg.SetValueEx(key, "LastKey", 0, winreg.REG_SZ, f"Компьютер\\{full}")
        for proc in __import__("psutil").process_iter(["name"]):
            if (proc.info.get("name") or "").lower() == "regedit.exe":
                try:
                    proc.kill()
                except Exception:
                    pass
        subprocess.Popen(["regedit.exe"])
    except Exception:
        log.exception("Failed to open regedit")


def basic_template(rid: str) -> BasicRestriction | None:
    for b in BASIC_RESTRICTIONS:
        if b.rid == rid:
            return b
    return None


def manual_restriction_from_basic(b: BasicRestriction) -> Restriction:
    return Restriction(
        kind="basic",
        rid=b.rid,
        name=b.name,
        description=b.description,
        key=b.key,
        hives=list(b.hives),
        disable_value=b.disable_value,
    )
