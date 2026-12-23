"""Quick security check-up: aggregates restrictions, autoruns, hosts, Defender and more."""
from __future__ import annotations

import os
import re
import time
import winreg
from pathlib import Path

from . import autorun, dashboard, network, restrictions, scheduler, taskmanager
from .logger import get_logger, log_action
from .ps import run_powershell

log = get_logger("checkup")

SEVERITY_ORDER = {"high": 0, "medium": 1, "info": 2}
SEVERITY_RU = {"high": "Высокая", "medium": "Средняя", "info": "Информация"}


def _finding(severity: str, category: str, title: str, detail: str, fix: dict | None = None, fix_hint: str = "") -> dict:
    return {
        "severity": severity,
        "category": category,
        "title": title,
        "detail": detail,
        "fix": fix,
        "fix_hint": fix_hint,
    }


def _user_dir_markers() -> list[str]:
    """Directory prefixes (lower-case, backslash-terminated) treated as user/temporary locations."""
    markers: list[str] = []
    for name in ("TEMP", "APPDATA", "LOCALAPPDATA"):
        value = (os.environ.get(name) or "").strip().lower().rstrip("\\/")
        if value:
            markers.append(value + "\\")
    markers.extend(["\\users\\public\\", "\\downloads\\"])
    return markers


def _suspicious_services(services: list[dict] | None = None) -> list[dict]:
    findings: list[dict] = []
    user_markers = _user_dir_markers()
    for svc in (taskmanager.list_services() if services is None else services):
        binpath = (svc.get("binpath") or "").strip()
        if not binpath:
            continue
        low = binpath.lower()
        exe = None
        m = re.search(r'"(?:\\\?\\)?([^"]+\.exe)"', binpath, re.IGNORECASE)
        if m:
            exe = m.group(1)
        else:
            m = re.search(r"(?:\\\?\\)?([a-zA-Z]:\\[^\s\"/]+\.exe|\b[a-zA-Z0-9_\-\.]+\.exe)", binpath, re.IGNORECASE)
            if m:
                exe = m.group(1)
        suspicious = False
        reason = ""
        # Check the interpreter first: `exe` also matches "cmd.exe" / "powershell.exe",
        # so the old `and not exe` guard silently skipped such services.
        interpreter_tags = ("powershell", "cmd.exe /c", "cmd /c", "mshta", "wscript", "cscript", "rundll32", "regsvr32")
        if any(tag in low for tag in interpreter_tags):
            suspicious = True
            reason = "Служба запускается через интерпретатор команд/сценариев"
        elif exe:
            exe_low = exe.lower().replace("/", "\\")
            if exe_low.endswith(".exe") and any(marker and marker in exe_low for marker in user_markers):
                suspicious = True
                reason = "Исполняемый файл службы находится в пользовательской или временной папке"
            elif re.match(r"^[a-zA-Z]:\\", exe) and not os.path.isfile(exe):
                suspicious = True
                reason = "Исполняемый файл службы не найден"
        if suspicious:
            findings.append(
                _finding(
                    "medium",
                    "Службы",
                    f"Подозрительная служба: {svc['display_name'] or svc['name']}",
                    f"{reason}. Имя: {svc['name']}; путь: {binpath}",
                    fix_hint=f"Проверьте службу на вкладке «Диспетчер задач → Службы» (sc qc {svc['name']}).",
                )
            )
    return findings


_TASK_SUSPICIOUS = re.compile(
    r"(-enc(odedcommand)?\b)|(frombase64string)|(downloadstring)|(invoke-webrequest)|(https?://)|"
    r"(\\appdata\\local\\temp\\)|(\\users\\public\\)|(mshta\b)|(wscript\b)|(regsvr32\b.*scrobj)",
    re.IGNORECASE,
)


def _suspicious_tasks(tasks: list[dict] | None = None) -> list[dict]:
    findings: list[dict] = []
    if tasks is None:
        try:
            tasks = scheduler.list_tasks(timeout=45)
        except Exception as exc:
            log.debug("scheduler scan skipped: %s", exc)
            return findings
    for task in tasks:
        actions = f"{task.get('execute', '')} {task.get('arguments', '')}".strip()
        if not actions:
            continue
        if _TASK_SUSPICIOUS.search(actions):
            findings.append(
                _finding(
                    "high",
                    "Планировщик",
                    f"Подозрительная задача: {task['name']}",
                    f"{actions} [{task['path']}]",
                    fix_hint="Проверьте задачу на вкладке «Автозапуск → Планировщик задач».",
                )
            )
    return findings


def run_quick_check(progress=None, stats: dict | None = None) -> list[dict]:
    """Run all checks. `progress(done, total, label)` is optional.

    When ``stats`` is a dict, it is filled with what was actually inspected
    (rules, autorun entries, hosts lines, services, tasks, duration) so the UI
    and the action journal can show the real scope of the scan.
    """
    started = time.perf_counter()
    findings: list[dict] = []
    info: dict = stats if stats is not None else {}
    info.update(
        {
            "restriction_rules": len(restrictions.BASIC_RESTRICTIONS),
            "restriction_checks": sum(len(b.hives) for b in restrictions.BASIC_RESTRICTIONS),
            "custom_rules": 0,
            "autoruns": 0,
            "hosts": 0,
            "services": None,
            "tasks": None,
            "security": False,
            "duration": 0.0,
        }
    )
    steps = [
        "ограничения", "автозапуск", "hosts", "UAC", "Defender и брандмауэр",
        "SmartScreen", "службы", "планировщик",
    ]
    total = len(steps)

    def report(i: int):
        if progress:
            progress(i, total, steps[i])

    # 1. Restrictions
    report(0)
    try:
        found = restrictions.scan_restrictions()
        info["custom_rules"] = len(restrictions.list_custom_rules())
        for r in found:
            sev = "medium" if r.kind == "custom" else "high"
            findings.append(
                _finding(
                    sev,
                    "Ограничения",
                    f"{r.kind_label}: {r.name}",
                    f"{r.description} — {r.location}",
                    fix={"action": "unlock_restriction", "restriction": r},
                )
            )
    except Exception:
        log.exception("checkup: restrictions")

    # 2. Autoruns
    report(1)
    try:
        groups = autorun.get_all_autoruns()
        info["autoruns"] = sum(len(items) for items in groups.values())
        for items in groups.values():
            for item in items:
                sev, reasons = autorun.autorun_risk(item)
                if not sev:
                    continue
                findings.append(
                    _finding(
                        sev,
                        "Автозапуск",
                        f"{item.name}",
                        f"{'; '.join(reasons)} — {item.location}",
                        fix={"action": "remove_autorun", "item": item},
                    )
                )
    except Exception:
        log.exception("checkup: autorun")

    # 3. Suspicious hosts entries
    report(2)
    try:
        text = network.read_hosts()
        entries = network.parse_hosts(text)
        info["hosts"] = len(entries)
        bad = [e for e in entries if e["suspicious"]]
        if bad:
            sample = "; ".join(f"{e['ip']} {' '.join(e['hostnames'])}" for e in bad[:6])
            findings.append(
                _finding(
                    "high",
                    "Сеть",
                    f"Подозрительные записи в hosts ({len(bad)})",
                    f"Домены Microsoft, антивирусов или популярных сервисов перенаправлены: {sample}",
                    fix={"action": "hosts_suspicious"},
                )
            )
    except Exception:
        log.exception("checkup: hosts")

    # 4. UAC
    report(3)
    sec: dict = {}
    try:
        sec = dashboard.get_security_status()
        info["security"] = True
        if not sec.get("uac_enabled", True):
            findings.append(
                _finding(
                    "high",
                    "Безопасность",
                    "Контроль учётных записей (UAC) отключён",
                    "EnableLUA = 0 — программы запускаются с полными правами без запроса подтверждения.",
                    fix={"action": "enable_uac"},
                )
            )
    except Exception:
        log.exception("checkup: security status")

    # 5. Defender & firewall
    report(4)
    defender = sec.get("defender") or {}
    if defender.get("available"):
        if not defender.get("antivirus") or not defender.get("service"):
            findings.append(
                _finding(
                    "high",
                    "Антивирус",
                    "Microsoft Defender отключён",
                    "Активная защита Defender не работает. Возможно, установлен сторонний антивирус или защита отключена вредоносной программой.",
                    fix_hint="Проверьте «Безопасность Windows» → «Защита от вирусов и угроз».",
                )
            )
        elif not defender.get("realtime"):
            findings.append(
                _finding(
                    "high",
                    "Антивирус",
                    "Защита в реальном времени отключена",
                    "Defender не проверяет файлы в реальном времени.",
                    fix_hint="Включите защиту в реальном времени в «Безопасности Windows».",
                )
            )
        age = int(defender.get("signature_age") or 0)
        if age > 7:
            findings.append(
                _finding(
                    "medium",
                    "Антивирус",
                    "Устаревшие базы Microsoft Defender",
                    f"Базы не обновлялись {age} дн. (версия {defender.get('signature_version') or '—'}).",
                    fix_hint="Запустите Windows Update или Update-MpSignature.",
                )
            )
    # Defender policy DisableAntiSpyware
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows Defender", 0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as key:
            try:
                val, _ = winreg.QueryValueEx(key, "DisableAntiSpyware")
                if int(val) != 0:
                    findings.append(
                        _finding(
                            "high",
                            "Антивирус",
                            "Политика отключения Microsoft Defender (DisableAntiSpyware)",
                            "В реестре задан параметр DisableAntiSpyware = 1.",
                            fix={"action": "remove_defender_policy"},
                        )
                    )
            except (FileNotFoundError, ValueError, TypeError):
                pass
    except OSError:
        pass
    for profile in sec.get("firewall") or []:
        if not profile.get("enabled"):
            findings.append(
                _finding(
                    "medium",
                    "Брандмауэр",
                    f"Брандмауэр Windows отключён: профиль {profile.get('name')}",
                    "Сетевой экран не фильтрует входящие подключения для этого профиля.",
                    fix={"action": "enable_firewall"},
                )
            )
            break

    # 6. SmartScreen
    report(5)
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", 0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as key:
            try:
                val, _ = winreg.QueryValueEx(key, "SmartScreenEnabled")
                if str(val).strip().lower() == "off":
                    findings.append(
                        _finding(
                            "medium",
                            "Безопасность",
                            "SmartScreen отключён",
                            "Проверка запускаемых программ и файлов из интернета отключена (SmartScreenEnabled = Off).",
                            fix={"action": "enable_smartscreen"},
                        )
                    )
            except FileNotFoundError:
                pass
    except OSError:
        pass

    # 7. Services
    report(6)
    try:
        services = taskmanager.list_services()
        info["services"] = len(services)
        findings.extend(_suspicious_services(services))
    except Exception:
        log.exception("checkup: services")

    # 8. Scheduled tasks
    report(7)
    try:
        tasks = scheduler.list_tasks(timeout=45)
    except Exception as exc:
        log.debug("scheduler scan skipped: %s", exc)
    else:
        info["tasks"] = len(tasks)
        findings.extend(_suspicious_tasks(tasks))

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["category"], f["title"]))
    info["duration"] = round(time.perf_counter() - started, 2)
    log_action(
        "Быстрая проверка",
        f"найдено: {len(findings)} (высоких: {sum(1 for f in findings if f['severity'] == 'high')}); "
        f"проверено: правил {info['restriction_rules']}, автозапуск {info['autoruns']}, hosts {info['hosts']}, "
        f"служб {info['services'] if info['services'] is not None else '—'}, "
        f"задач {info['tasks'] if info['tasks'] is not None else '—'}, {info['duration']:.1f} с",
    )
    return findings


# ---------------------------------------------------------------------------
# Fix application
# ---------------------------------------------------------------------------

def _set_hklm_dword(path: str, name: str, value: int) -> None:
    with winreg.CreateKeyEx(
        winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY
    ) as key:
        winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, value)


def apply_fix(fix: dict) -> tuple[bool, str]:
    action = (fix or {}).get("action")
    try:
        if action == "unlock_restriction":
            return restrictions.unlock_restriction(fix["restriction"])
        if action == "remove_autorun":
            return autorun.remove_autorun(fix["item"])
        if action == "hosts_suspicious":
            count, err = network.remove_suspicious_hosts_entries()
            if err:
                return False, err
            return True, f"Отключено записей hosts: {count}"
        if action == "enable_uac":
            _set_hklm_dword(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA", 1)
            log_action("Включение UAC", "EnableLUA = 1")
            return True, "UAC включён. Перезагрузите компьютер."
        if action == "remove_defender_policy":
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows Defender", 0,
                    winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY,
                ) as key:
                    winreg.DeleteValue(key, "DisableAntiSpyware")
            except FileNotFoundError:
                pass
            log_action("Удалена политика DisableAntiSpyware", "")
            return True, "Политика отключения Defender удалена"
        if action == "enable_firewall":
            run_powershell(
                "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True -ErrorAction Stop", timeout=25
            )
            log_action("Включение брандмауэра Windows", "все профили")
            return True, "Брандмауэр Windows включён для всех профилей"
        if action == "enable_smartscreen":
            with winreg.CreateKeyEx(
                winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", 0,
                winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY,
            ) as key:
                winreg.SetValueEx(key, "SmartScreenEnabled", 0, winreg.REG_SZ, "Warn")
            log_action("Включение SmartScreen", "SmartScreenEnabled = Warn")
            return True, "SmartScreen включён (режим предупреждения)"
    except PermissionError:
        return False, "Нет прав: запустите totalityX от имени администратора"
    except Exception as exc:
        return False, str(exc)
    return False, "Неизвестное действие"
