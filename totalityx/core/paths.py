"""Paths and application-wide constants."""
from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "totalityX"
APP_VERSION = "0.1.0"
APP_TAGLINE = "Windows Security Toolkit"


def app_root() -> Path:
    """Directory that holds portable app data (restrictions, othersoftware, assets)."""
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        # Portable, user-editable folders live next to the executable (build.ps1 copies
        # them there). If they are absent, fall back to PyInstaller's bundled data dir.
        if (exe_dir / "restrictions").is_dir() or (exe_dir / "othersoftware").is_dir():
            return exe_dir
        bundled = exe_dir / "_internal"
        return bundled if bundled.is_dir() else exe_dir
    return Path(__file__).resolve().parents[2]


def data_dir() -> Path:
    """Per-user writable data directory."""
    override = os.environ.get("TOTALITYX_DATA_DIR")
    if override:
        base = Path(override)
    else:
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / APP_NAME
    base.mkdir(parents=True, exist_ok=True)
    return base


def logs_dir() -> Path:
    p = data_dir() / "logs"
    p.mkdir(parents=True, exist_ok=True)
    return p


def backups_dir() -> Path:
    p = data_dir() / "backups"
    p.mkdir(parents=True, exist_ok=True)
    return p


def quarantine_dir() -> Path:
    p = backups_dir() / "quarantine"
    p.mkdir(parents=True, exist_ok=True)
    return p


def config_path() -> Path:
    return data_dir() / "config.json"


def restrictions_dir() -> Path:
    p = app_root() / "restrictions"
    p.mkdir(parents=True, exist_ok=True)
    return p


def othersoftware_dir() -> Path:
    return app_root() / "othersoftware"


def assets_dir() -> Path:
    return app_root() / "assets"
