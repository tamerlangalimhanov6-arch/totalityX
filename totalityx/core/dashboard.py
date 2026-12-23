"""System overview data for the dashboard."""
from __future__ import annotations

import os
import platform
import socket
import time
import winreg

import psutil

from . import winapi
from .logger import get_logger
from .ps import as_list, ps_json

log = get_logger("dashboard")

# Prime CPU counters so the first reading is meaningful.
try:
    psutil.cpu_percent(interval=None)
except Exception:
    pass


def _reg_str(root, path: str, name: str) -> str:
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            value, _ = winreg.QueryValueEx(key, name)
            return str(value)
    except OSError:
        return ""


def _reg_int(root, path: str, name: str):
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            value, _ = winreg.QueryValueEx(key, name)
            return int(value)
    except (OSError, ValueError, TypeError):
        return None


def windows_product_name(product: str, build: str) -> str:
    """Return the real Windows name.

    Windows 11 still stores the legacy ``ProductName = "Windows 10 ..."`` in the
    registry, so the name is derived from the build number instead (Windows 11
    starts with build 22000).
    """
    product = (product or "").strip()
    try:
        build_num = int(str(build).split(".")[0])
    except (TypeError, ValueError):
        build_num = 0
    if build_num >= 22000 and product.startswith("Windows 10"):
        return "Windows 11" + product[len("Windows 10"):]
    return product


def windows_edition_label(product: str, edition: str) -> str:
    """Human-readable edition suffix; empty when the product name already includes it."""
    edition = (edition or "").strip()
    if not edition:
        return ""
    name = (product or "").lower()
    aliases = {
        "professional": ("pro",),
        "professionalworkstation": ("pro for workstations",),
        "professionaleducation": ("pro education",),
        "core": ("home",),
        "coresinglelanguage": ("home",),
        "corecountryspecific": ("home",),
        "enterprise": ("enterprise",),
        "education": ("education",),
        "iotenterprise": ("iot enterprise", "enterprise"),
    }
    known = aliases.get(edition.lower(), (edition.lower(),))
    if any(alias in name for alias in known):
        return ""
    return f" ({edition})"


def get_static_info() -> dict:
    hklm = winreg.HKEY_LOCAL_MACHINE
    cv = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    build = _reg_str(hklm, cv, "CurrentBuild") or _reg_str(hklm, cv, "CurrentBuildNumber")
    raw_product = _reg_str(hklm, cv, "ProductName") or f"Windows {platform.release()}"
    product = windows_product_name(raw_product, build)
    ubr = _reg_int(hklm, cv, "UBR")
    display = _reg_str(hklm, cv, "DisplayVersion") or _reg_str(hklm, cv, "ReleaseId")
    build_full = f"{build}.{ubr}" if build and ubr is not None else build
    edition = _reg_str(hklm, cv, "EditionID")
    cpu_name = _reg_str(hklm, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "ProcessorNameString")
    cpu_name = " ".join(cpu_name.split()) or platform.processor() or "Неизвестный процессор"
    try:
        hostname = socket.gethostname()
    except Exception:
        hostname = os.environ.get("COMPUTERNAME", "")
    try:
        user = os.environ.get("USERNAME") or psutil.Process().username()
    except Exception:
        user = os.environ.get("USERNAME", "")
    return {
        "os_name": product,
        "os_display": display,
        "os_build": build_full,
        "os_edition": edition,
        "architecture": platform.machine(),
        "hostname": hostname,
        "user": user,
        "cpu_name": cpu_name,
        "cpu_cores_physical": psutil.cpu_count(logical=False) or 0,
        "cpu_cores_logical": psutil.cpu_count(logical=True) or 0,
        "cpu_freq_mhz": _cpu_freq(),
        "ram_total": psutil.virtual_memory().total,
        "is_admin": winapi.is_admin(),
        "boot_time": psutil.boot_time(),
        "python": platform.python_version(),
    }


def _cpu_freq() -> int:
    try:
        freq = psutil.cpu_freq()
        return int(freq.max or freq.current or 0)
    except Exception:
        return 0


def disk_caption(mountpoint: str, label: str, fstype: str) -> str:
    """Caption for a disk row: ``C: · Windows 11 · NTFS`` (the label is optional)."""
    parts = [mountpoint.rstrip("\\/") or mountpoint]
    label = (label or "").strip()
    if label:
        parts.append(label)
    if fstype:
        parts.append(fstype)
    return " · ".join(parts)


def get_live_stats() -> dict:
    cpu = psutil.cpu_percent(interval=None)
    try:
        per_cpu = psutil.cpu_percent(interval=None, percpu=True)
    except Exception:
        per_cpu = []
    vm = psutil.virtual_memory()
    try:
        swap = psutil.swap_memory()
    except Exception:
        swap = None
    disks: list[dict] = []
    for part in psutil.disk_partitions(all=False):
        if "cdrom" in part.opts.lower() or not part.fstype:
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except (PermissionError, OSError):
            continue
        disks.append(
            {
                "device": part.device,
                "mountpoint": part.mountpoint,
                "label": winapi.volume_label(part.mountpoint),
                "fstype": part.fstype,
                "total": usage.total,
                "used": usage.used,
                "free": usage.free,
                "percent": usage.percent,
            }
        )
    battery = None
    try:
        bat = psutil.sensors_battery()
        if bat is not None:
            battery = {"percent": round(bat.percent), "plugged": bool(bat.power_plugged)}
    except Exception:
        battery = None
    top: list[dict] = []
    for proc in psutil.process_iter(["pid", "name", "memory_info"]):
        try:
            info = proc.info
            mem = info.get("memory_info")
            if not mem:
                continue
            top.append({"pid": info["pid"], "name": info.get("name") or "—", "memory_mb": mem.rss / (1024 * 1024)})
        except Exception:
            continue
    top.sort(key=lambda p: p["memory_mb"], reverse=True)
    return {
        "cpu": cpu,
        "per_cpu": per_cpu,
        "ram_percent": vm.percent,
        "ram_used": vm.used,
        "ram_total": vm.total,
        "ram_available": vm.available,
        "swap_percent": swap.percent if swap else 0,
        "disks": disks,
        "uptime": max(0.0, time.time() - psutil.boot_time()),
        "processes": len(psutil.pids()),
        "battery": battery,
        "top_processes": top[:6],
    }


def get_security_status() -> dict:
    """UAC, Microsoft Defender, firewall and Secure Boot state (may take a few seconds)."""
    ps = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    hklm = winreg.HKEY_LOCAL_MACHINE
    enable_lua = _reg_int(hklm, ps, "EnableLUA")
    consent = _reg_int(hklm, ps, "ConsentPromptBehaviorAdmin")
    status: dict = {
        "uac_enabled": enable_lua != 0 if enable_lua is not None else True,
        "uac_consent": consent,
        "defender": {"available": False},
        "firewall": [],
        "secure_boot": None,
    }
    script = r"""
$out = [ordered]@{}
try {
  $mp = Get-MpComputerStatus -ErrorAction Stop
  $out.DefenderAvailable = $true
  $out.AntivirusEnabled = [bool]$mp.AntivirusEnabled
  $out.RealTimeProtectionEnabled = [bool]$mp.RealTimeProtectionEnabled
  $out.AMServiceEnabled = [bool]$mp.AMServiceEnabled
  $out.SignatureAge = [int]$mp.AntivirusSignatureAge
  $out.SignatureVersion = [string]$mp.AntivirusSignatureVersion
  $out.TamperProtected = [bool]$mp.IsTamperProtected
} catch { $out.DefenderAvailable = $false }
try {
  $out.Firewall = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{ Name = [string]$_.Name; Enabled = [bool]$_.Enabled }
  })
} catch { $out.Firewall = @() }
try {
  $sb = Confirm-SecureBootUEFI -ErrorAction Stop
  $out.SecureBoot = [bool]$sb
} catch { $out.SecureBoot = $null }
$out
"""
    try:
        raw = ps_json(script, timeout=35)
    except Exception as exc:
        log.debug("security status PowerShell failed: %s", exc)
        raw = None
    if isinstance(raw, dict):
        if raw.get("DefenderAvailable"):
            status["defender"] = {
                "available": True,
                "antivirus": bool(raw.get("AntivirusEnabled")),
                "realtime": bool(raw.get("RealTimeProtectionEnabled")),
                "service": bool(raw.get("AMServiceEnabled")),
                "signature_age": int(raw.get("SignatureAge") or 0),
                "signature_version": raw.get("SignatureVersion") or "",
                "tamper": bool(raw.get("TamperProtected")),
            }
        fw = []
        for item in as_list(raw.get("Firewall")):
            if isinstance(item, dict):
                fw.append({"name": str(item.get("Name") or ""), "enabled": bool(item.get("Enabled"))})
        status["firewall"] = fw
        sb = raw.get("SecureBoot")
        status["secure_boot"] = bool(sb) if sb is not None else None
    return status
