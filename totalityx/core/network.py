"""Network helpers: hosts file editor, DNS configuration and active connections."""
from __future__ import annotations

import ipaddress
import os
import re
import shutil
import socket
from datetime import datetime

import psutil

from . import paths
from .logger import get_logger, log_action
from .ps import as_list, ps_json, ps_quote, run_powershell

log = get_logger("network")

HOSTS_HEADER = """# Copyright (c) 1993-2009 Microsoft Corp.
#
# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.
#
# This file contains the mappings of IP addresses to host names. Each
# entry should be kept on an individual line. The IP address and the host name
# should be separated by at least one space.
#
# ----------------------------------
#       totalityX hosts manager
# ----------------------------------
"""

_PROTECTED_DOMAINS = (
    "windowsupdate.com", "update.microsoft.com", "microsoft.com", "windows.com", "msftncsi.com",
    "msftconnecttest.com", "defender.microsoft.com", "smartscreen.microsoft.com",
    "kaspersky.com", "kaspersky.ru", "drweb.ru", "drweb.com", "avast.com", "avg.com", "eset.com",
    "bitdefender.com", "malwarebytes.com", "avira.com", "norton.com", "mcafee.com", "trendmicro.com",
    "adguard.com", "virustotal.com", "google.com", "yandex.ru", "yandex.com",
)

_HOST_RE = re.compile(r"^[A-Za-z0-9_]([A-Za-z0-9_\-\.]*[A-Za-z0-9_])?$")


def hosts_path():
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    return os.path.join(root, "System32", "drivers", "etc", "hosts")


def is_suspicious_mapping(ip: str, hostnames: list[str]) -> bool:
    for host in hostnames:
        h = host.lower().rstrip(".")
        for domain in _PROTECTED_DOMAINS:
            if h == domain or h.endswith("." + domain):
                return True
    return False


def read_hosts() -> str:
    path = hosts_path()
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except FileNotFoundError:
        return HOSTS_HEADER
    except OSError as exc:
        log.debug("read_hosts: %s", exc)
        raise


def parse_hosts(text: str) -> list[dict]:
    """Return mapping lines (active and commented-out) with 0-based line indices."""
    entries: list[dict] = []
    for idx, raw in enumerate(text.splitlines()):
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            body = line.lstrip("#").strip()
            enabled = False
        else:
            hash_pos = line.find("#")
            body = line[:hash_pos].strip() if hash_pos >= 0 else line
            enabled = True
        if not body:
            continue
        parts = body.split()
        if len(parts) < 2:
            continue
        ip = parts[0]
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue  # ordinary comment
        hostnames = [p for p in parts[1:] if _HOST_RE.match(p)]
        if not hostnames:
            continue
        entries.append(
            {
                "line": idx,
                "ip": ip,
                "hostnames": hostnames,
                "enabled": enabled,
                "raw": raw,
                "suspicious": enabled and is_suspicious_mapping(ip, hostnames),
            }
        )
    return entries


def lines_from_text(text: str) -> list[str]:
    return text.splitlines()


def toggle_line(lines: list[str], index: int) -> None:
    if not 0 <= index < len(lines):
        return
    line = lines[index]
    if line.lstrip().startswith("#"):
        stripped = line.lstrip()
        indent = line[: len(line) - len(stripped)]
        body = stripped.lstrip("#")
        if body.startswith(" "):
            body = body[1:]
        lines[index] = indent + body
    else:
        lines[index] = "#" + line


def remove_line(lines: list[str], index: int) -> None:
    if 0 <= index < len(lines):
        lines[index] = ""


def add_entry(lines: list[str], ip: str, hostname: str) -> None:
    ip = ip.strip()
    hostname = hostname.strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError as exc:
        raise ValueError("Некорректный IP-адрес") from exc
    if not hostname or not _HOST_RE.match(hostname):
        raise ValueError("Некорректное имя узла")
    lines.append(f"{ip} {hostname}")


def save_hosts(lines: list[str]) -> tuple[bool, str]:
    """Back up the current hosts file, then write the new content."""
    path = hosts_path()
    try:
        backup = None
        if os.path.isfile(path):
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            backup = paths.backups_dir() / f"hosts_{stamp}.bak"
            shutil.copy2(path, backup)
        content = "\n".join(lines).rstrip("\n") + "\n"
        with open(path, "w", encoding="utf-8", newline="\r\n") as fh:
            fh.write(content)
        log_action("Изменён файл hosts", f"резервная копия: {backup.name if backup else 'нет'}")
        return True, "Файл hosts сохранён"
    except PermissionError:
        return False, "Нет прав на запись hosts: запустите totalityX от имени администратора"
    except OSError as exc:
        return False, str(exc)


def remove_suspicious_hosts_entries() -> tuple[int, str | None]:
    """Disable (comment out) all suspicious hosts entries. Returns (count, error)."""
    try:
        text = read_hosts()
    except OSError as exc:
        return 0, str(exc)
    lines = lines_from_text(text)
    entries = parse_hosts(text)
    changed = 0
    for entry in entries:
        if entry["suspicious"]:
            toggle_line(lines, entry["line"])
            changed += 1
    if not changed:
        return 0, None
    ok, msg = save_hosts(lines)
    if not ok:
        return 0, msg
    log_action("Отключены подозрительные записи hosts", f"{changed} шт.")
    return changed, None


def open_hosts_in_notepad() -> None:
    os.system(f'notepad.exe "{hosts_path()}"')


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------

def flush_dns() -> tuple[bool, str]:
    try:
        run_powershell("Clear-DnsClientCache", timeout=15)
        log_action("Сброс кэша DNS", "Clear-DnsClientCache")
        return True, "Кэш DNS сброшен"
    except Exception as exc:
        return False, str(exc)


def list_dns() -> list[dict]:
    script = r"""
Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object {
  $ad = $null
  try { $ad = Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction Stop } catch {}
  [pscustomobject]@{
    Alias = [string]$_.InterfaceAlias
    Index = [int]$_.InterfaceIndex
    Servers = @($_.ServerAddresses)
    Status = if ($ad) { [string]$ad.Status } else { '' }
    Description = if ($ad) { [string]$ad.InterfaceDescription } else { '' }
  }
}
"""
    raw = ps_json(script, timeout=30)
    rows: list[dict] = []
    for item in as_list(raw):
        if not isinstance(item, dict):
            continue
        alias = str(item.get("Alias") or "")
        if not alias or "Loopback" in alias:
            continue
        servers = [str(s) for s in as_list(item.get("Servers")) if s]
        status = str(item.get("Status") or "")
        if not servers and status.lower() != "up":
            continue
        rows.append(
            {
                "alias": alias,
                "index": int(item.get("Index") or 0),
                "servers": servers,
                "servers_text": ", ".join(servers) if servers else "автоматически (DHCP)",
                "status": status,
                "description": str(item.get("Description") or ""),
            }
        )
    rows.sort(key=lambda r: r["alias"].lower())
    return rows


def set_dns(alias: str, servers: list[str]) -> tuple[bool, str]:
    cleaned: list[str] = []
    for s in servers:
        s = s.strip()
        if not s:
            continue
        try:
            addr = ipaddress.ip_address(s)
        except ValueError:
            return False, f"Некорректный IP-адрес DNS: {s}"
        cleaned.append(str(addr))
    if not cleaned:
        return False, "Укажите хотя бы один DNS-сервер"
    arr = ",".join(ps_quote(s) for s in cleaned)
    script = (
        f"Set-DnsClientServerAddress -InterfaceAlias {ps_quote(alias)} -ServerAddresses @({arr}) -ErrorAction Stop; "
        "Clear-DnsClientCache"
    )
    try:
        run_powershell(script, timeout=25)
        log_action("Изменены DNS-серверы", f"{alias} → {', '.join(cleaned)}")
        return True, f"DNS для «{alias}» обновлены"
    except Exception as exc:
        msg = str(exc)
        if "Access" in msg or "отказано" in msg.lower() or "denied" in msg.lower():
            msg = "Нет прав: запустите totalityX от имени администратора"
        return False, msg


def reset_dns(alias: str) -> tuple[bool, str]:
    script = (
        f"Set-DnsClientServerAddress -InterfaceAlias {ps_quote(alias)} -ResetServerAddresses -ErrorAction Stop; "
        "Clear-DnsClientCache"
    )
    try:
        run_powershell(script, timeout=25)
        log_action("Сброшены DNS-серверы", f"{alias} → автоматически")
        return True, f"DNS для «{alias}» теперь назначаются автоматически"
    except Exception as exc:
        return False, str(exc)


# ---------------------------------------------------------------------------
# Active connections
# ---------------------------------------------------------------------------

STATUS_RU = {
    psutil.CONN_ESTABLISHED: "Установлено",
    psutil.CONN_LISTEN: "Прослушивание",
    psutil.CONN_TIME_WAIT: "TIME_WAIT",
    psutil.CONN_CLOSE_WAIT: "CLOSE_WAIT",
    psutil.CONN_SYN_SENT: "SYN_SENT",
    psutil.CONN_SYN_RECV: "SYN_RECV",
    psutil.CONN_FIN_WAIT1: "FIN_WAIT1",
    psutil.CONN_FIN_WAIT2: "FIN_WAIT2",
    psutil.CONN_CLOSING: "CLOSING",
    psutil.CONN_LAST_ACK: "LAST_ACK",
    psutil.CONN_NONE: "—",
    psutil.CONN_DELETE_TCB: "DELETE_TCB",
}


def _fmt_addr(addr) -> str:
    if not addr:
        return "*"
    ip, port = addr[0], addr[1]
    if ":" in ip:
        return f"[{ip}]:{port}"
    return f"{ip}:{port}"


def list_connections() -> list[dict]:
    names: dict[int, str] = {}
    rows: list[dict] = []
    try:
        conns = psutil.net_connections(kind="inet")
    except Exception as exc:
        log.exception("net_connections: %s", exc)
        return []
    for conn in conns:
        pid = conn.pid or 0
        if pid and pid not in names:
            try:
                names[pid] = psutil.Process(pid).name()
            except Exception:
                names[pid] = ""
        proto = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
        rows.append(
            {
                "proto": proto,
                "local": _fmt_addr(conn.laddr),
                "remote": _fmt_addr(conn.raddr) if conn.raddr else "*",
                "status": STATUS_RU.get(conn.status, conn.status or "—"),
                "raw_status": conn.status or "",
                "pid": pid,
                "process": names.get(pid, ""),
            }
        )
    order = {"Установлено": 0, "Прослушивание": 1}
    rows.sort(key=lambda r: (order.get(r["status"], 2), r["process"].lower(), r["pid"]))
    return rows
