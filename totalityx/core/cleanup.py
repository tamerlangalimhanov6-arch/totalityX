"""Safe disk cleanup: temp files, caches, crash dumps and the recycle bin."""
from __future__ import annotations

import ctypes
import os
import shutil
import tempfile
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path

from .logger import get_logger, log_action
from .winapi import format_bytes

log = get_logger("cleanup")

_FILE_ATTRIBUTE_REPARSE_POINT = 0x400


@dataclass
class CleanupTarget:
    tid: str
    name: str
    description: str
    kind: str  # dir | glob | recycle
    paths: list[str]
    patterns: list[str] | None = None
    admin: bool = False
    recommended: bool = True


def _env(name: str) -> str:
    return os.environ.get(name, "")


def get_targets() -> list[CleanupTarget]:
    windir = _env("SystemRoot") or r"C:\Windows"
    local = _env("LOCALAPPDATA")
    appdata = _env("APPDATA")
    programdata = _env("ProgramData")
    targets: list[CleanupTarget] = [
        CleanupTarget(
            "user_temp", "Временные файлы пользователя",
            "Содержимое папки %TEMP% текущего пользователя.", "dir", [tempfile.gettempdir()],
        ),
        CleanupTarget(
            "windows_temp", "Временные файлы Windows",
            "Содержимое C:\\Windows\\Temp (часть файлов может быть занята системой).", "dir",
            [str(Path(windir) / "Temp")], admin=True,
        ),
        CleanupTarget(
            "recent", "Недавние документы",
            "Список недавних файлов в проводнике (ярлыки, не сами документы).", "dir",
            [str(Path(appdata) / r"Microsoft\Windows\Recent")] if appdata else [],
        ),
        CleanupTarget(
            "prefetch", "Кэш Prefetch",
            "Файлы предзагрузки Windows. Очистка может слегка замедлить первый запуск программ.", "dir",
            [str(Path(windir) / "Prefetch")], admin=True, recommended=False,
        ),
        CleanupTarget(
            "thumbnails", "Кэш миниатюр и значков",
            "thumbcache_*.db и iconcache_*.db — пересоздаются автоматически.", "glob",
            [str(Path(local) / r"Microsoft\Windows\Explorer")] if local else [],
            patterns=["thumbcache_*.db", "iconcache_*.db"],
        ),
        CleanupTarget(
            "crash_dumps", "Дампы аварий и отчёты об ошибках",
            "CrashDumps, WER ReportArchive/ReportQueue.", "dir",
            [p for p in [
                str(Path(local) / "CrashDumps") if local else "",
                str(Path(programdata) / r"Microsoft\Windows\WER\ReportArchive") if programdata else "",
                str(Path(programdata) / r"Microsoft\Windows\WER\ReportQueue") if programdata else "",
            ] if p],
            admin=True,
        ),
        CleanupTarget(
            "d3d_cache", "Кэш шейдеров DirectX",
            "%LOCALAPPDATA%\\D3DSCache.", "dir",
            [str(Path(local) / "D3DSCache")] if local else [],
        ),
        CleanupTarget(
            "gpu_cache", "Кэш драйверов NVIDIA / AMD",
            "Кэши шейдеров DXCache / GLCache видеодрайверов.", "dir",
            [p for p in [
                str(Path(local) / r"NVIDIA\DXCache") if local else "",
                str(Path(local) / r"NVIDIA\GLCache") if local else "",
                str(Path(local) / r"AMD\DxCache") if local else "",
            ] if p],
            recommended=False,
        ),
        CleanupTarget(
            "wu_download", "Загруженные обновления Windows",
            "C:\\Windows\\SoftwareDistribution\\Download — кэш уже скачанных обновлений.", "dir",
            [str(Path(windir) / r"SoftwareDistribution\Download")], admin=True, recommended=False,
        ),
        CleanupTarget(
            "recycle", "Корзина",
            "Безвозвратно очищает корзину всех пользователей.", "recycle", [],
        ),
    ]
    return targets


# ---------------------------------------------------------------------------
# Recycle bin (SHQueryRecycleBinW / SHEmptyRecycleBinW)
# ---------------------------------------------------------------------------

class _SHQUERYRBINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("i64Size", ctypes.c_longlong),
        ("i64NumItems", ctypes.c_longlong),
    ]


def recycle_bin_info() -> tuple[int, int]:
    """Return (size_bytes, items) for the recycle bin."""
    try:
        info = _SHQUERYRBINFO()
        info.cbSize = ctypes.sizeof(info)
        shell32 = ctypes.windll.shell32
        hr = shell32.SHQueryRecycleBinW(None, ctypes.byref(info))
        if hr != 0:
            return 0, 0
        return max(0, int(info.i64Size)), max(0, int(info.i64NumItems))
    except Exception:
        return 0, 0


def empty_recycle_bin() -> tuple[bool, str]:
    try:
        shell32 = ctypes.windll.shell32
        # SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND
        hr = shell32.SHEmptyRecycleBinW(None, None, 0x7)
        ok = hr in (0, 0x8000FFFF)  # S_OK or empty already (E_UNEXPECTED)
        log_action("Очистка корзины", "успешно" if ok else f"код 0x{hr & 0xFFFFFFFF:08X}", ok=ok)
        return ok, "Корзина очищена" if ok else f"Не удалось очистить корзину (0x{hr & 0xFFFFFFFF:08X})"
    except Exception as exc:
        return False, str(exc)


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------

def _is_reparse(entry: os.DirEntry) -> bool:
    try:
        st = entry.stat(follow_symlinks=False)
        return bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT) or entry.is_symlink()
    except OSError:
        return True


def _walk_stats(path: Path) -> tuple[int, int]:
    size = 0
    count = 0
    try:
        with os.scandir(path) as it:
            for entry in it:
                try:
                    if entry.is_dir(follow_symlinks=False):
                        if _is_reparse(entry):
                            continue
                        s, c = _walk_stats(Path(entry.path))
                        size += s
                        count += c
                    else:
                        size += entry.stat(follow_symlinks=False).st_size
                        count += 1
                except OSError:
                    continue
    except OSError:
        pass
    return size, count


def _glob_stats(directory: Path, patterns: list[str]) -> tuple[int, int]:
    size = 0
    count = 0
    try:
        for pattern in patterns:
            for file in directory.glob(pattern):
                try:
                    if file.is_file():
                        size += file.stat().st_size
                        count += 1
                except OSError:
                    continue
    except OSError:
        pass
    return size, count


def scan_target(target: CleanupTarget) -> dict:
    size = 0
    count = 0
    if target.kind == "recycle":
        size, count = recycle_bin_info()
    elif target.kind == "glob":
        for p in target.paths:
            s, c = _glob_stats(Path(p), target.patterns or [])
            size += s
            count += c
    else:
        for p in target.paths:
            path = Path(p)
            if path.is_dir():
                s, c = _walk_stats(path)
                size += s
                count += c
    return {"id": target.tid, "size": size, "size_text": format_bytes(size), "count": count}


def scan_all(targets: list[CleanupTarget] | None = None, progress=None) -> dict[str, dict]:
    targets = targets or get_targets()
    result: dict[str, dict] = {}
    for i, target in enumerate(targets):
        if progress:
            progress(i, len(targets), target.name)
        result[target.tid] = scan_target(target)
    return result


# ---------------------------------------------------------------------------
# Cleaning
# ---------------------------------------------------------------------------

def _remove_entry(path: str) -> bool:
    """Delete a file or directory tree, skipping reparse points and locked files."""
    try:
        if os.path.isdir(path) and not os.path.islink(path):
            st = os.lstat(path)
            if getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT:
                return False
            with os.scandir(path) as it:
                for entry in it:
                    _remove_entry(entry.path)
            os.rmdir(path)
        else:
            try:
                os.chmod(path, 0o700)
            except OSError:
                pass
            os.unlink(path)
        return True
    except OSError:
        return False


def _clean_dir(path: str, stats: dict) -> None:
    try:
        with os.scandir(path) as it:
            entries = list(it)
    except OSError:
        return
    for entry in entries:
        try:
            if entry.is_dir(follow_symlinks=False) and _is_reparse(entry):
                continue
            if entry.is_dir(follow_symlinks=False):
                s, c = _walk_stats(Path(entry.path))
                stats["size"] += s
                stats["count"] += c
                if _remove_entry(entry.path):
                    stats["freed"] += s
                else:
                    stats["errors"] += 1
                    stats["freed"] += max(0, s - _walk_stats(Path(entry.path))[0]) if os.path.exists(entry.path) else s
            else:
                try:
                    size = entry.stat(follow_symlinks=False).st_size
                except OSError:
                    size = 0
                if _remove_entry(entry.path):
                    stats["freed"] += size
                    stats["count"] += 1
                else:
                    stats["errors"] += 1
        except OSError:
            stats["errors"] += 1


def clean_target(target: CleanupTarget) -> dict:
    stats = {"size": 0, "count": 0, "freed": 0, "errors": 0}
    if target.kind == "recycle":
        size, count = recycle_bin_info()
        ok, _msg = empty_recycle_bin()
        stats = {"size": size, "count": count, "freed": size if ok else 0, "errors": 0 if ok else 1}
    elif target.kind == "glob":
        for p in target.paths:
            directory = Path(p)
            if not directory.is_dir():
                continue
            for pattern in target.patterns or []:
                for file in list(directory.glob(pattern)):
                    try:
                        size = file.stat().st_size
                    except OSError:
                        size = 0
                    if _remove_entry(str(file)):
                        stats["freed"] += size
                        stats["count"] += 1
                    else:
                        stats["errors"] += 1
    else:
        for p in target.paths:
            path = Path(p)
            if path.is_dir():
                _clean_dir(str(path), stats)
    log_action(
        "Очистка",
        f"{target.name}: освобождено {format_bytes(stats['freed'])}, файлов {stats['count']}, ошибок {stats['errors']}",
    )
    stats["freed_text"] = format_bytes(stats["freed"])
    return stats


def clean_selected(target_ids: list[str], progress=None) -> dict:
    """Clean selected targets. Returns total freed/count/errors and per-target results."""
    targets = [t for t in get_targets() if t.tid in set(target_ids)]
    total = {"freed": 0, "count": 0, "errors": 0, "per_target": {}}
    for i, target in enumerate(targets):
        if progress:
            progress(i, len(targets), target.name)
        res = clean_target(target)
        total["per_target"][target.tid] = res
        total["freed"] += res["freed"]
        total["count"] += res["count"]
        total["errors"] += res["errors"]
    total["freed_text"] = format_bytes(total["freed"])
    return total
