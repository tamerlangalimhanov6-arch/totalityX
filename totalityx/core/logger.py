"""Logging setup and the human-readable action journal."""
from __future__ import annotations

import json
import logging
import threading
from datetime import datetime
from logging.handlers import RotatingFileHandler

from . import paths

_configured = False
_lock = threading.Lock()


def setup_logging() -> None:
    global _configured
    if _configured:
        return
    log_dir = paths.logs_dir()
    handler = RotatingFileHandler(
        log_dir / "totalityx.log", maxBytes=1024 * 1024, backupCount=3, encoding="utf-8"
    )
    handler.setFormatter(
        logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s", "%Y-%m-%d %H:%M:%S")
    )
    root = logging.getLogger("totalityx")
    root.setLevel(logging.DEBUG)
    root.addHandler(handler)
    root.propagate = False
    _configured = True


def get_logger(name: str) -> logging.Logger:
    setup_logging()
    return logging.getLogger(f"totalityx.{name}")


def actions_log_path():
    return paths.logs_dir() / "actions.log"


def _is_admin_safe() -> bool:
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def log_action(action: str, details: str = "", ok: bool = True) -> None:
    """Append an entry to the action journal (actions.log, JSON lines)."""
    log = get_logger("actions")
    entry = {
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "action": action,
        "details": details,
        "ok": bool(ok),
        "admin": _is_admin_safe(),
    }
    try:
        with _lock:
            with open(actions_log_path(), "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:  # pragma: no cover - journal must never break an action
        log.exception("Failed to write action journal")
    log.info("%s | %s | ok=%s", action, details, ok)


def read_actions(limit: int = 1000) -> list[dict]:
    path = actions_log_path()
    if not path.exists():
        return []
    entries: list[dict] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except Exception:
                    continue
    except Exception:
        return []
    entries.reverse()
    return entries[:limit]


def clear_actions() -> None:
    try:
        actions_log_path().write_text("", encoding="utf-8")
    except Exception:
        get_logger("actions").exception("Failed to clear action journal")
