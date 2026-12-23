"""Processes and Windows services via psutil + sc.exe."""
from __future__ import annotations

import os
import subprocess
import time

import psutil

from . import winapi
from .logger import get_logger, log_action

log = get_logger("taskmanager")
CREATE_NO_WINDOW = 0x08000000

STATUS_RU = {
    "running": "Работает",
    "stopped": "Остановлена",
    "paused": "Приостановлена",
    "start_pending": "Запускается",
    "stop_pending": "Останавливается",
    "continue_pending": "Продолжается",
    "pause_pending": "Приостанавливается",
    "unknown": "Неизвестно",
}

START_TYPE_RU = {
    "automatic": "Автоматически",
    "manual": "Вручную",
    "disabled": "Отключена",
    "boot": "Загрузка",
    "system": "Система",
    "unknown": "Неизвестно",
}

PRIORITIES = [
    ("Реального времени", getattr(psutil, "REALTIME_PRIORITY_CLASS", 256)),
    ("Высокий", getattr(psutil, "HIGH_PRIORITY_CLASS", 128)),
    ("Выше среднего", getattr(psutil, "ABOVE_NORMAL_PRIORITY_CLASS", 32768)),
    ("Обычный", getattr(psutil, "NORMAL_PRIORITY_CLASS", 32)),
    ("Ниже среднего", getattr(psutil, "BELOW_NORMAL_PRIORITY_CLASS", 16384)),
    ("Низкий", getattr(psutil, "IDLE_PRIORITY_CLASS", 64)),
]


def decode_console(data: bytes) -> str:
    if not data:
        return ""
    for enc in ("oem", "cp866", "cp1251", "utf-8"):
        try:
            return data.decode(enc).strip()
        except Exception:
            continue
    return data.decode("utf-8", errors="replace").strip()


def _friendly_user(username: str | None) -> str:
    if not username:
        return ""
    if "\\" in username:
        domain, user = username.split("\\", 1)
        if domain.upper() == "NT AUTHORITY":
            return user.upper()
        return user
    return username


_PROC_ATTRS = ["pid", "name", "exe", "memory_info", "num_threads", "create_time"]
_cpu_cache: dict[tuple[int, float], float] = {}
_cpu_cache_time = 0.0
_version_cache: dict[str, tuple[str, str]] = {}


def list_processes() -> list[dict]:
    global _cpu_cache, _cpu_cache_time
    now = time.monotonic()
    elapsed = now - _cpu_cache_time if _cpu_cache_time else 0.0
    _cpu_cache_time = now
    new_cpu_cache: dict[tuple[int, float], float] = {}
    procs: list[dict] = []

    def iter_procs():
        # psutil >= 7 returns empty .info unless attrs are requested explicitly.
        return psutil.process_iter(attrs=_PROC_ATTRS, ad_value=None)

    for proc in iter_procs():
        try:
            info = proc.info or {}
            pid = info.get("pid")
            if pid is None:
                pid = proc.pid
            name = info.get("name") or "—"
            try:
                status = proc.status()
            except Exception:
                status = "unknown"
            suspended = status == psutil.STATUS_STOPPED
            create_time = info.get("create_time") or 0
            try:
                ct = proc.cpu_times()
                total_cpu = (ct.user or 0.0) + (ct.system or 0.0)
            except Exception:
                total_cpu = None
            cpu = 0.0
            if pid == 0:
                total_cpu = None  # System Idle Process reports idle time, not CPU usage
            if total_cpu is not None:
                key = (pid, float(create_time))
                new_cpu_cache[key] = total_cpu
                prev = _cpu_cache.get(key)
                if prev is not None and elapsed > 0:
                    cpu = max(0.0, (total_cpu - prev) / elapsed * 100.0)
            try:
                mem = info.get("memory_info")
                mem_mb = mem.rss / (1024 * 1024) if mem is not None else 0.0
            except Exception:
                mem_mb = 0.0
            exe = info.get("exe") or ""
            try:
                user = _friendly_user(proc.username())
            except Exception:
                user = ""
            if not user and pid in (0, 4):
                user = "SYSTEM"
            critical = winapi.is_process_critical(pid) if pid and pid != 0 else None
            desc = ""
            if exe:
                cached = _version_cache.get(exe)
                if cached is None:
                    vi = winapi.get_file_version_info(exe)
                    cached = (vi.get("description", ""), vi.get("product", ""))
                    if len(_version_cache) > 4096:
                        _version_cache.clear()
                    _version_cache[exe] = cached
                desc = cached[0] or cached[1]
            procs.append(
                {
                    "pid": pid,
                    "name": name,
                    "status": "Suspended" if suspended else "Working",
                    "suspended": suspended,
                    "user": user,
                    "critical": critical,
                    "cpu": round(cpu, 1),
                    "memory_mb": round(mem_mb, 1),
                    "description": desc,
                    "exe": exe,
                    "create_time": create_time,
                    "threads": info.get("num_threads") or 0,
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
        except Exception:
            continue
    _cpu_cache = new_cpu_cache
    procs.sort(key=lambda p: p["memory_mb"], reverse=True)
    return procs


def terminate_process(pid: int) -> tuple[bool, str]:
    try:
        proc = psutil.Process(pid)
        name = proc.name()
        proc.kill()
        log_action("Завершён процесс", f"{name} (PID {pid})")
        return True, f"Процесс {name} (PID {pid}) завершён"
    except psutil.NoSuchProcess:
        return True, "Процесс уже завершён"
    except psutil.AccessDenied as exc:
        log_action("Завершение процесса", f"PID {pid}: доступ запрещён", ok=False)
        return False, f"Доступ запрещён (нужны права администратора): {exc}"
    except Exception as exc:
        log_action("Завершение процесса", f"PID {pid}: {exc}", ok=False)
        return False, str(exc)


def terminate_processes(pids: list[int], uncritical_first: bool = False) -> list[tuple[int, bool, str]]:
    results = []
    for pid in pids:
        if uncritical_first:
            try:
                winapi.set_process_critical(pid, False)
            except Exception:
                pass
        ok, msg = terminate_process(pid)
        results.append((pid, ok, msg))
    return results


def terminate_tree(pid: int) -> tuple[bool, str]:
    """Kill a process and all of its descendants."""
    try:
        parent = psutil.Process(pid)
    except psutil.NoSuchProcess:
        return True, "Процесс уже завершён"
    name = parent.name()
    procs = []
    try:
        procs = parent.children(recursive=True)
    except Exception:
        procs = []
    procs.append(parent)
    for proc in procs:
        try:
            proc.kill()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    gone, alive = psutil.wait_procs(procs, timeout=3)
    if alive:
        log_action("Завершение дерева процессов", f"{name} (PID {pid}): не все процессы завершены", ok=False)
        return False, f"Не удалось завершить {len(alive)} процесс(ов) — возможно, нужны права администратора"
    log_action("Завершено дерево процессов", f"{name} (PID {pid}), процессов: {len(procs)}")
    return True, f"Дерево процессов «{name}» завершено ({len(procs)} шт.)"


def suspend_process(pid: int) -> tuple[bool, str]:
    try:
        winapi.suspend_process(pid)
        log_action("Процесс заморожен", f"PID {pid}")
        return True, "Процесс заморожен"
    except Exception as exc:
        return False, str(exc)


def resume_process(pid: int) -> tuple[bool, str]:
    try:
        winapi.resume_process(pid)
        log_action("Процесс разморожен", f"PID {pid}")
        return True, "Процесс разморожен"
    except Exception as exc:
        return False, str(exc)


def set_critical(pid: int, critical: bool) -> tuple[bool, str]:
    try:
        winapi.set_process_critical(pid, critical)
        log_action("Критичность процесса", f"PID {pid} → {'критический' if critical else 'обычный'}")
        return True, "Готово"
    except Exception as exc:
        return False, str(exc)


def set_priority(pid: int, nice_value: int) -> tuple[bool, str]:
    try:
        proc = psutil.Process(pid)
        proc.nice(nice_value)
        label = next((name for name, val in PRIORITIES if val == nice_value), str(nice_value))
        log_action("Приоритет процесса", f"PID {pid} → {label}")
        return True, f"Приоритет изменён: {label}"
    except Exception as exc:
        return False, str(exc)


def priority_label(pid: int) -> str:
    try:
        value = psutil.Process(pid).nice()
        return next((name for name, val in PRIORITIES if val == value), "—")
    except Exception:
        return "—"


# ---------------------------------------------------------------------------
# Services
# ---------------------------------------------------------------------------


def list_services() -> list[dict]:
    services: list[dict] = []
    try:
        iterator = psutil.win_service_iter()
    except Exception as exc:  # pragma: no cover
        log.exception("win_service_iter unavailable: %s", exc)
        return services
    for svc in iterator:
        try:
            raw = svc.as_dict()
        except Exception:
            try:
                raw = {
                    "name": svc.name(),
                    "display_name": svc.display_name(),
                    "status": svc.status(),
                    "start_type": "unknown",
                    "binpath": "",
                    "username": "",
                }
            except Exception:
                continue
        status = raw.get("status", "unknown")
        start_type = raw.get("start_type", "unknown")
        services.append(
            {
                "name": raw.get("name", ""),
                "display_name": raw.get("display_name", ""),
                "status": status,
                "status_ru": STATUS_RU.get(status, status),
                "start_type": start_type,
                "start_type_ru": START_TYPE_RU.get(start_type, start_type),
                "binpath": raw.get("binpath", "") or "",
                "username": _friendly_user(raw.get("username", "") or ""),
            }
        )
    services.sort(key=lambda s: (s["display_name"] or s["name"]).lower())
    return services


def _run_sc(*args: str, timeout: int = 25) -> tuple[int, str]:
    try:
        cp = subprocess.run(
            ["sc.exe", *args],
            capture_output=True,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
        output = decode_console(cp.stdout) or decode_console(cp.stderr)
        return cp.returncode, output
    except subprocess.TimeoutExpired:
        return 1, "Служба не ответила вовремя"
    except Exception as exc:
        return 1, str(exc)


def service_action(name: str, action: str) -> tuple[bool, str]:
    action = action.lower()
    labels = {
        "start": "Запуск службы",
        "stop": "Остановка службы",
        "restart": "Перезапуск службы",
        "delete": "Удаление службы",
    }
    if action == "start":
        rc, out = _run_sc("start", name)
    elif action == "stop":
        rc, out = _run_sc("stop", name)
    elif action == "restart":
        _run_sc("stop", name)
        rc, out = _run_sc("start", name)
    elif action == "delete":
        _run_sc("stop", name)
        rc, out = _run_sc("delete", name)
    else:
        return False, f"Неизвестное действие: {action}"
    ok = rc == 0
    log_action(labels.get(action, action), f"{name}: {'успешно' if ok else out}", ok=ok)
    if ok and action == "delete":
        return True, "Служба помечена для удаления (до перезагрузки)"
    return ok, out or ("Готово" if ok else "Ошибка выполнения")


def format_status(status: str) -> str:
    return STATUS_RU.get(status, status)
