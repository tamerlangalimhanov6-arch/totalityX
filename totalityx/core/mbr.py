"""MBR backup and restore (raw first sector of a physical drive).

Requires administrator rights. Based on SimpleUnlocker's MBRBackup feature (GPL-2.0).
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import struct
from ctypes import wintypes
from datetime import datetime
from pathlib import Path

from . import paths, winapi
from .logger import get_logger, log_action
from .ps import as_list, ps_json

log = get_logger("mbr")

SECTOR_SIZE = 512
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
OPEN_EXISTING = 3
FILE_BEGIN = 0

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.CreateFileW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
]
_k32.CreateFileW.restype = wintypes.HANDLE
_k32.ReadFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
_k32.ReadFile.restype = wintypes.BOOL
_k32.WriteFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
_k32.WriteFile.restype = wintypes.BOOL
_k32.SetFilePointer.argtypes = [wintypes.HANDLE, ctypes.c_long, ctypes.POINTER(ctypes.c_long), wintypes.DWORD]
_k32.SetFilePointer.restype = wintypes.DWORD
_k32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
_k32.FlushFileBuffers.restype = wintypes.BOOL
_k32.CloseHandle.argtypes = [wintypes.HANDLE]
_k32.CloseHandle.restype = wintypes.BOOL

_INVALID_HANDLE = wintypes.HANDLE(-1).value

MBR_TYPES = {
    0x00: "Пусто", 0x01: "FAT12", 0x04: "FAT16 <32M", 0x05: "Расширенный (CHS)", 0x06: "FAT16",
    0x07: "NTFS / exFAT", 0x0B: "FAT32 (CHS)", 0x0C: "FAT32 (LBA)", 0x0E: "FAT16 (LBA)", 0x0F: "Расширенный (LBA)",
    0x11: "Скрытый FAT12", 0x12: "OEM", 0x27: "Windows Recovery", 0x42: "Dynamic (LDM)", 0x82: "Linux swap",
    0x83: "Linux", 0x8E: "LVM", 0xA5: "FreeBSD", 0xAF: "HFS+", 0xEE: "GPT (защитный)", 0xEF: "EFI System",
}


def _open_drive(index: int, write: bool = False):
    access = GENERIC_READ | (GENERIC_WRITE if write else 0)
    path = rf"\\.\PhysicalDrive{int(index)}"
    handle = _k32.CreateFileW(path, access, FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, 0, None)
    if not handle or handle == _INVALID_HANDLE or handle == 0xFFFFFFFFFFFFFFFF:
        err = ctypes.get_last_error()
        raise ctypes.WinError(err)
    return handle


def read_sector(index: int, size: int = SECTOR_SIZE) -> bytes:
    handle = _open_drive(index, write=False)
    try:
        buf = ctypes.create_string_buffer(size)
        read = wintypes.DWORD(0)
        if not _k32.ReadFile(handle, buf, size, ctypes.byref(read), None):
            raise ctypes.WinError(ctypes.get_last_error())
        if read.value != size:
            raise OSError(f"Прочитано {read.value} из {size} байт")
        return buf.raw[: size]
    finally:
        _k32.CloseHandle(handle)


def write_sector(index: int, data: bytes) -> None:
    if len(data) != SECTOR_SIZE:
        raise ValueError("Сектор должен быть длиной 512 байт")
    handle = _open_drive(index, write=True)
    try:
        if _k32.SetFilePointer(handle, 0, None, FILE_BEGIN) == 0xFFFFFFFF:
            raise ctypes.WinError(ctypes.get_last_error())
        written = wintypes.DWORD(0)
        if not _k32.WriteFile(handle, data, len(data), ctypes.byref(written), None):
            raise ctypes.WinError(ctypes.get_last_error())
        if written.value != len(data):
            raise OSError(f"Записано {written.value} из {len(data)} байт")
        _k32.FlushFileBuffers(handle)
    finally:
        _k32.CloseHandle(handle)


def disk_info() -> list[dict]:
    """List physical drives with model, size and partition style."""
    script = r"""
Get-CimInstance Win32_DiskDrive | ForEach-Object {
  $style = $null
  try { $style = [string](Get-Disk -Number $_.Index -ErrorAction Stop).PartitionStyle } catch { $style = '' }
  [pscustomobject]@{
    Index = [int]$_.Index
    Model = [string]$_.Model
    Size = [int64]$_.Size
    Interface = [string]$_.InterfaceType
    Partitions = [int]$_.Partitions
    PartitionStyle = $style
    Serial = ([string]$_.SerialNumber).Trim()
  }
}
"""
    try:
        raw = ps_json(script, timeout=25)
    except Exception:
        log.exception("disk_info failed")
        raw = None
    disks: list[dict] = []
    for item in as_list(raw):
        if not isinstance(item, dict):
            continue
        disks.append(
            {
                "index": int(item.get("Index") or 0),
                "model": (item.get("Model") or "").strip() or "Диск",
                "size": int(item.get("Size") or 0),
                "interface": item.get("Interface") or "",
                "partitions": int(item.get("Partitions") or 0),
                "partition_style": (item.get("PartitionStyle") or "").strip(),
                "serial": (item.get("Serial") or "").strip(),
            }
        )
    if not disks:
        for i in range(4):
            try:
                data = read_sector(i)
                if any(data):
                    disks.append(
                        {"index": i, "model": "Физический диск", "size": 0, "interface": "", "partitions": 0,
                         "partition_style": "MBR" if data[510:512] == b"\x55\xaa" else "", "serial": ""}
                    )
            except OSError:
                continue
    disks.sort(key=lambda d: d["index"])
    return disks


def parse_mbr(data: bytes) -> dict:
    """Parse MBR signature and the four primary partition entries."""
    if len(data) < SECTOR_SIZE:
        return {"valid": False, "signature": "", "partitions": [], "is_gpt": False}
    signature = data[510:512].hex().upper()
    parts: list[dict] = []
    for i in range(4):
        off = 446 + i * 16
        status, _chs1, ptype, _chs2, lba, sectors = struct.unpack("<B3sB3sII", data[off: off + 16])
        if ptype == 0 and lba == 0 and sectors == 0:
            continue
        parts.append(
            {
                "index": i + 1,
                "active": status == 0x80,
                "type_id": ptype,
                "type": MBR_TYPES.get(ptype, f"Тип 0x{ptype:02X}"),
                "lba": lba,
                "sectors": sectors,
                "size": sectors * SECTOR_SIZE,
                "gpt": ptype == 0xEE,
            }
        )
    return {
        "valid": data[510:512] == b"\x55\xaa",
        "signature": signature,
        "partitions": parts,
        "is_gpt": any(p["gpt"] for p in parts),
    }


def create_backup(disk_index: int, model: str = "") -> Path:
    data = read_sector(disk_index)
    info = parse_mbr(data)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    target = paths.backups_dir() / f"mbr_disk{disk_index}_{stamp}.mbr"
    meta_path = target.with_suffix(".mbr.json")
    target.write_bytes(data)
    meta = {
        "disk": int(disk_index),
        "model": model,
        "created": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "sha256": hashlib.sha256(data).hexdigest(),
        "valid_mbr": info["valid"],
        "is_gpt": info["is_gpt"],
        "partitions": info["partitions"],
    }
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    log_action("Резервная копия MBR", f"Диск {disk_index}: {target.name} ({len(data)} байт, подпись {info['signature']})")
    return target


def list_backups() -> list[dict]:
    directory = paths.backups_dir()
    if not directory.exists():
        return []
    result: list[dict] = []
    for file in sorted(directory.glob("mbr_disk*.mbr"), key=lambda p: p.stat().st_mtime, reverse=True):
        meta_path = file.with_suffix(".mbr.json")
        meta: dict = {}
        if meta_path.exists():
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
            except Exception:
                meta = {}
        result.append(
            {
                "path": file,
                "name": file.name,
                "disk": meta.get("disk"),
                "model": meta.get("model", ""),
                "created": meta.get("created", datetime.fromtimestamp(file.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S")),
                "size": file.stat().st_size,
                "valid_mbr": meta.get("valid_mbr"),
                "is_gpt": meta.get("is_gpt"),
                "sha256": meta.get("sha256", ""),
            }
        )
    return result


def delete_backup(backup_path) -> bool:
    path = Path(backup_path)
    removed = False
    for target in (path, path.with_suffix(".mbr.json")):
        try:
            if target.exists():
                target.unlink()
                removed = True
        except OSError:
            log.exception("Failed to delete MBR backup file %s", target)
    if removed:
        log_action("Удалена резервная копия MBR", path.name)
    return removed


def restore_backup(disk_index: int, backup_path) -> tuple[bool, str]:
    path = Path(backup_path)
    if not path.exists():
        return False, "Файл резервной копии не найден"
    data = path.read_bytes()
    if len(data) != SECTOR_SIZE:
        return False, f"Некорректный размер файла: {len(data)} байт (ожидается 512)"
    if data[510:512] != b"\x55\xaa":
        return False, "Файл не содержит корректной подписи MBR (55 AA)"
    try:
        write_sector(disk_index, data)
        log_action("Восстановление MBR", f"Диск {disk_index} ← {path.name}")
        return True, "Сектор MBR восстановлен. Перезагрузите компьютер, чтобы изменения вступили в силу."
    except PermissionError:
        msg = "Доступ запрещён: запустите программу от имени администратора и закройте программы, использующие диск"
        log_action("Восстановление MBR", f"Диск {disk_index}: {msg}", ok=False)
        return False, msg
    except OSError as exc:
        log_action("Восстановление MBR", f"Диск {disk_index}: {exc}", ok=False)
        return False, f"{exc}. Возможно, том заблокирован системой — попробуйте из среды восстановления."


def export_raw_backup(disk_index: int, destination) -> Path:
    data = read_sector(disk_index)
    dest = Path(destination)
    dest.write_bytes(data)
    log_action("Экспорт MBR", f"Диск {disk_index} → {dest}")
    return dest
