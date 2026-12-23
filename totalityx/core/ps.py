"""Tiny helper for calling Windows PowerShell with UTF-8 output."""
from __future__ import annotations

import base64
import json
import subprocess

from .logger import get_logger

log = get_logger("powershell")
CREATE_NO_WINDOW = 0x08000000
_PRELUDE = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $OutputEncoding=[System.Text.Encoding]::UTF8; $ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; "


def run_powershell(script: str, timeout: int = 30) -> str:
    """Run a PowerShell snippet and return UTF-8 stdout. Raises RuntimeError on failure."""
    full = _PRELUDE + script
    encoded = base64.b64encode(full.encode("utf-16-le")).decode("ascii")
    try:
        cp = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                encoded,
            ],
            capture_output=True,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"PowerShell не ответил за {timeout} с") from exc
    out = cp.stdout.decode("utf-8", errors="replace").lstrip("\ufeff").strip()
    err = cp.stderr.decode("utf-8", errors="replace").strip()
    if cp.returncode != 0:
        raise RuntimeError(err or out or f"PowerShell завершился с кодом {cp.returncode}")
    return out


def ps_json(script: str, timeout: int = 30):
    """Run PowerShell that yields objects and return parsed JSON (list normalised by caller)."""
    out = run_powershell(script.rstrip() + " | ConvertTo-Json -Compress -Depth 6", timeout=timeout)
    if not out:
        return None
    try:
        return json.loads(out)
    except Exception as exc:
        raise RuntimeError(f"Не удалось разобрать ответ PowerShell: {exc}; raw={out[:200]!r}") from exc


def as_list(value) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def ps_quote(value: str) -> str:
    """Single-quote a string for PowerShell."""
    return "'" + str(value).replace("'", "''") + "'"
