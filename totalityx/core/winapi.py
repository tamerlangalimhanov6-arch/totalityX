"""Thin ctypes / Win32 helpers (no pywin32 dependency)."""
from __future__ import annotations

import ctypes
import hashlib
import os
import random
import string
import subprocess
import sys
from ctypes import wintypes
from pathlib import Path

import psutil

from .logger import get_logger

log = get_logger("winapi")

CREATE_NO_WINDOW = 0x08000000
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_SET_INFORMATION = 0x0200
PROCESS_SUSPEND_RESUME = 0x0800
PROCESS_TERMINATE = 0x0001
SW_SHOWNORMAL = 1
SW_HIDE = 0


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _launch_spec() -> tuple[str, str]:
    """Return (executable, parameters) that re-launch the current app."""
    if getattr(sys, "frozen", False):
        exe = sys.executable
        params = subprocess.list2cmdline(sys.argv[1:])
    else:
        exe = sys.executable
        entry = Path(__file__).resolve().parents[2] / "run.py"
        params = subprocess.list2cmdline([str(entry), *sys.argv[1:]])
    return exe, params


def relaunch_as_admin() -> bool:
    exe, params = _launch_spec()
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, SW_SHOWNORMAL)
        return int(rc) > 32
    except Exception:
        log.exception("Elevation failed")
        return False


def run_program(path: str, args: str = "", as_admin: bool = False, hidden: bool = False, wait: bool = False):
    """Start an executable. Returns Popen for normal launches, None for elevated ShellExecute."""
    path = str(path)
    if as_admin and not is_admin():
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", path, args or None, None, SW_HIDE if hidden else SW_SHOWNORMAL
        )
        if int(rc) <= 32:
            raise OSError(f"Не удалось запустить '{path}' от имени администратора (код {rc})")
        return None
    cmd = f'"{path}" {args}' if args else [path]
    startup = None
    if hidden:
        startup = subprocess.STARTUPINFO()
        startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startup.wShowWindow = 0
    proc = subprocess.Popen(
        cmd,
        shell=False,
        startupinfo=startup,
        creationflags=CREATE_NO_WINDOW if hidden else 0,
    )
    if wait:
        proc.wait()
    return proc


def run_command(command: str, as_admin: bool = False, hidden: bool = False):
    """Run an arbitrary shell command line (like Win+R)."""
    command = command.strip()
    if not command:
        return None
    if as_admin and not is_admin():
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", "cmd.exe", f'/c {command}', None, SW_HIDE if hidden else SW_SHOWNORMAL
        )
        if int(rc) <= 32:
            raise OSError(f"Не удалось выполнить команду от имени администратора (код {rc})")
        return None
    startup = None
    if hidden:
        startup = subprocess.STARTUPINFO()
        startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startup.wShowWindow = 0
    return subprocess.Popen(command, shell=True, startupinfo=startup, creationflags=CREATE_NO_WINDOW if hidden else 0)


def open_folder(path) -> None:
    target = Path(path)
    if target.is_file():
        target = target.parent
    if not target.exists():
        target = target.parent
    if target.exists():
        os.startfile(str(target))  # noqa: S606 - intended shell open
    else:
        raise FileNotFoundError(str(target))


def open_url(url: str) -> bool:
    """Open an http(s) URL in the default browser. Returns False for other schemes or on failure."""
    import webbrowser

    target = str(url or "").strip()
    if not target.lower().startswith(("http://", "https://")):
        return False
    try:
        return bool(webbrowser.open(target, new=2))
    except Exception:
        log.exception("Failed to open URL")
        return False


def open_file_location(path: str) -> None:
    """Open Explorer with the given file selected."""
    p = Path(path)
    if p.exists():
        subprocess.Popen(["explorer.exe", f"/select,{p}"])
    else:
        parent = p.parent
        while not parent.exists() and parent != parent.parent:
            parent = parent.parent
        os.startfile(str(parent))


class _SHELLEXECUTEINFOW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("fMask", ctypes.c_ulong),
        ("hwnd", wintypes.HWND),
        ("lpVerb", wintypes.LPCWSTR),
        ("lpFile", wintypes.LPCWSTR),
        ("lpParameters", wintypes.LPCWSTR),
        ("lpDirectory", wintypes.LPCWSTR),
        ("nShow", ctypes.c_int),
        ("hInstApp", wintypes.HINSTANCE),
        ("lpIDList", ctypes.c_void_p),
        ("lpClass", wintypes.LPCWSTR),
        ("hkeyClass", wintypes.HKEY),
        ("dwHotKey", wintypes.DWORD),
        ("hIcon", wintypes.HANDLE),
        ("hProcess", wintypes.HANDLE),
    ]


def show_file_properties(path: str) -> bool:
    sei = _SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(sei)
    sei.fMask = 0x0000000C  # SEE_MASK_INVOKEIDLIST
    sei.lpVerb = "properties"
    sei.lpFile = str(path)
    sei.nShow = SW_SHOWNORMAL
    try:
        return bool(ctypes.windll.shell32.ShellExecuteExW(ctypes.byref(sei)))
    except Exception:
        log.exception("ShellExecuteEx(properties) failed")
        return False


# ---------------------------------------------------------------------------
# Process internals (suspend / resume / critical)
# ---------------------------------------------------------------------------

_ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

_kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_kernel32.OpenProcess.restype = wintypes.HANDLE
_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.CloseHandle.restype = wintypes.BOOL

_ntdll.NtSuspendProcess.argtypes = [wintypes.HANDLE]
_ntdll.NtSuspendProcess.restype = ctypes.c_ulong
_ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
_ntdll.NtResumeProcess.restype = ctypes.c_ulong
_ntdll.NtSetInformationProcess.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong]
_ntdll.NtSetInformationProcess.restype = ctypes.c_ulong
_ntdll.NtQueryInformationProcess.argtypes = [
    wintypes.HANDLE,
    ctypes.c_int,
    ctypes.c_void_p,
    ctypes.c_ulong,
    ctypes.POINTER(ctypes.c_ulong),
]
_ntdll.NtQueryInformationProcess.restype = ctypes.c_ulong


def _open_process(pid: int, access: int):
    handle = _kernel32.OpenProcess(access, False, int(pid))
    if not handle:
        err = ctypes.get_last_error()
        raise ctypes.WinError(err)
    return handle


def suspend_process(pid: int) -> None:
    handle = _open_process(pid, PROCESS_SUSPEND_RESUME)
    try:
        status = _ntdll.NtSuspendProcess(handle)
        if status != 0:
            raise OSError(f"NtSuspendProcess: 0x{status & 0xFFFFFFFF:08X}")
    finally:
        _kernel32.CloseHandle(handle)


def resume_process(pid: int) -> None:
    handle = _open_process(pid, PROCESS_SUSPEND_RESUME)
    try:
        status = _ntdll.NtResumeProcess(handle)
        if status != 0:
            raise OSError(f"NtResumeProcess: 0x{status & 0xFFFFFFFF:08X}")
    finally:
        _kernel32.CloseHandle(handle)


def set_process_critical(pid: int, critical: bool) -> None:
    handle = _open_process(pid, PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION)
    try:
        value = ctypes.c_int(1 if critical else 0)
        # ProcessBreakOnTermination = 29
        status = _ntdll.NtSetInformationProcess(handle, 29, ctypes.byref(value), ctypes.sizeof(value))
        if status != 0:
            raise OSError(f"Не удалось изменить критичность процесса (0x{status & 0xFFFFFFFF:08X})")
    finally:
        _kernel32.CloseHandle(handle)


def is_process_critical(pid: int) -> bool | None:
    try:
        handle = _open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION)
    except OSError:
        return None
    try:
        value = ctypes.c_ulong(0)
        ret_len = ctypes.c_ulong(0)
        status = _ntdll.NtQueryInformationProcess(
            handle, 29, ctypes.byref(value), ctypes.sizeof(value), ctypes.byref(ret_len)
        )
        if status != 0 or ret_len.value != ctypes.sizeof(value):
            return None
        return bool(value.value)
    except Exception:
        return None
    finally:
        _kernel32.CloseHandle(handle)


def is_process_suspended(pid: int) -> bool | None:
    """Detect suspension via NtQuerySystemInformation-free heuristic using psutil threads.

    psutil exposes process status; on Windows suspended processes usually report 'stopped'.
    """
    try:
        proc = psutil.Process(pid)
        return proc.status() == psutil.STATUS_STOPPED
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Version info for executables
# ---------------------------------------------------------------------------

_version = ctypes.WinDLL("version", use_last_error=True)
_version.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
_version.GetFileVersionInfoSizeW.restype = wintypes.DWORD
_version.GetFileVersionInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
_version.GetFileVersionInfoW.restype = wintypes.BOOL
_version.VerQueryValueW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_uint)]
_version.VerQueryValueW.restype = wintypes.BOOL

_version_cache: dict[str, dict] = {}


def get_file_version_info(path: str) -> dict:
    """Return FileDescription/CompanyName/ProductName/FileVersion for a PE file."""
    if not path:
        return {}
    key = path.lower()
    if key in _version_cache:
        return _version_cache[key]
    result: dict[str, str] = {}
    try:
        if not os.path.isfile(path):
            _version_cache[key] = result
            return result
        size = _version.GetFileVersionInfoSizeW(path, None)
        if not size:
            _version_cache[key] = result
            return result
        buf = ctypes.create_string_buffer(size)
        if not _version.GetFileVersionInfoW(path, 0, size, buf):
            _version_cache[key] = result
            return result
        ptr = ctypes.c_void_p()
        length = ctypes.c_uint(0)
        langs: list[tuple[int, int]] = []
        if _version.VerQueryValueW(buf, "\\VarFileInfo\\Translation", ctypes.byref(ptr), ctypes.byref(length)):
            if ptr.value and length.value >= 4:
                arr = ctypes.cast(ptr, ctypes.POINTER(ctypes.c_ushort))
                count = length.value // 4
                for i in range(min(count, 4)):
                    langs.append((arr[i * 2], arr[i * 2 + 1]))
        if not langs:
            langs = [(0x0409, 0x04B0), (0x0409, 0x04E4), (0x0419, 0x04B0)]
        fields = {
            "FileDescription": "description",
            "CompanyName": "company",
            "ProductName": "product",
            "FileVersion": "version",
        }
        for lang, cp in langs:
            if result.get("description") and result.get("company"):
                break
            for field, out_key in fields.items():
                if out_key in result:
                    continue
                sub = f"\\StringFileInfo\\{lang:04x}{cp:04x}\\{field}"
                p2 = ctypes.c_void_p()
                l2 = ctypes.c_uint(0)
                if _version.VerQueryValueW(buf, sub, ctypes.byref(p2), ctypes.byref(l2)) and p2.value:
                    text = ctypes.wstring_at(p2.value, l2.value).rstrip("\x00").strip()
                    if text:
                        result[out_key] = text
    except Exception:
        result = result or {}
    _version_cache[key] = result
    return result


# ---------------------------------------------------------------------------
# Window enumeration (anti-banner utility)
# ---------------------------------------------------------------------------

_GWL_EXSTYLE = -20
_WS_EX_TOPMOST = 0x00000008


class _RECT(ctypes.Structure):
    _fields_ = [("left", ctypes.c_long), ("top", ctypes.c_long), ("right", ctypes.c_long), ("bottom", ctypes.c_long)]


class _MONITORINFO(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("rcMonitor", _RECT), ("rcWork", _RECT), ("dwFlags", wintypes.DWORD)]


_SHELL_CLASSES = {
    "Progman",
    "WorkerW",
    "Shell_TrayWnd",
    "Shell_SecondaryTrayWnd",
    "Windows.UI.Core.CoreWindow",
    "MultitaskingViewFrame",
    "ForegroundStaging",
    "XamlExplorerHostIslandWindow",
    "ApplicationFrameWindow",
}


def list_topmost_windows() -> list[dict]:
    """Enumerate visible topmost windows that cover a monitor (potential fake banners)."""
    user32 = ctypes.windll.user32
    found: list[dict] = []
    EnumWindowsProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def callback(hwnd, _lparam):
        try:
            if not user32.IsWindowVisible(hwnd):
                return True
            exstyle = user32.GetWindowLongW(hwnd, _GWL_EXSTYLE)
            topmost = bool(exstyle & _WS_EX_TOPMOST)
            rect = _RECT()
            if not user32.GetWindowRect(hwnd, ctypes.byref(rect)):
                return True
            width = rect.right - rect.left
            height = rect.bottom - rect.top
            if width <= 0 or height <= 0:
                return True
            monitor = user32.MonitorFromWindow(hwnd, 2)  # MONITOR_DEFAULTTONEAREST
            mi = _MONITORINFO()
            mi.cbSize = ctypes.sizeof(mi)
            if not user32.GetMonitorInfoW(monitor, ctypes.byref(mi)):
                return True
            mon = mi.rcMonitor
            covers = (
                rect.left <= mon.left
                and rect.top <= mon.top
                and rect.right >= mon.right
                and rect.bottom >= mon.bottom
            )
            if not covers:
                return True
            # skip minimized windows (placed off-screen)
            if rect.left <= -30000 or rect.top <= -30000:
                return True
            title = ctypes.create_unicode_buffer(512)
            user32.GetWindowTextW(hwnd, title, 512)
            cls = ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(hwnd, cls, 256)
            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if not topmost:
                return True
            class_name = cls.value
            proc_name = ""
            try:
                proc_name = psutil.Process(pid.value).name()
            except Exception:
                pass
            suspicious = class_name not in _SHELL_CLASSES and proc_name.lower() not in ("explorer.exe", "dwm.exe")
            found.append(
                {
                    "hwnd": int(hwnd),
                    "pid": int(pid.value),
                    "title": title.value,
                    "class": class_name,
                    "process": proc_name,
                    "topmost": topmost,
                    "suspicious": suspicious,
                    "width": width,
                    "height": height,
                }
            )
        except Exception:
            pass
        return True

    try:
        user32.EnumWindows(EnumWindowsProc(callback), 0)
    except Exception:
        log.exception("EnumWindows failed")
    found.sort(key=lambda w: (not w["suspicious"], w["process"].lower()))
    return found


# ---------------------------------------------------------------------------
# Misc utilities
# ---------------------------------------------------------------------------


def random_title(min_len: int = 8, max_len: int = 18) -> str:
    length = random.randint(min_len, max_len)
    return "".join(random.choice(string.ascii_letters + string.digits) for _ in range(length))


def sha256_file(path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def volume_label(mountpoint: str) -> str:
    """Return the volume label of a drive root such as ``C:\\`` (empty string if unavailable)."""
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        get_info = kernel32.GetVolumeInformationW
        get_info.argtypes = [
            wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
            wintypes.LPWSTR, wintypes.DWORD,
        ]
        get_info.restype = wintypes.BOOL
        label = ctypes.create_unicode_buffer(261)
        if get_info(mountpoint, label, 261, None, None, None, None, 0):
            return label.value.strip()
    except Exception:
        log.debug("volume_label(%r) failed", mountpoint, exc_info=True)
    return ""


def format_bytes(value: float | int | None) -> str:
    if value is None:
        return "—"
    try:
        num = float(value)
    except Exception:
        return "—"
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ"):
        if abs(num) < 1024 or unit == "ТБ":
            if unit == "Б":
                return f"{int(num)} {unit}"
            return f"{num:.1f} {unit}"
        num /= 1024
    return f"{num:.1f} ТБ"


def format_duration(seconds: float) -> str:
    try:
        seconds = int(max(0, seconds))
    except Exception:
        return "—"
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, _ = divmod(rem, 60)
    parts = []
    if days:
        parts.append(f"{days} д")
    if hours:
        parts.append(f"{hours} ч")
    if minutes and not days:
        parts.append(f"{minutes} мин")
    return " ".join(parts) or "только что"
