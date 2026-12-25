"""Built-in usage self-test: ``totalityX --self-test [report.json]``.

Opens every page, switches secondary tabs, waits for background loaders and
writes a JSON report. Useful for validating standalone (PyInstaller) builds.
"""
from __future__ import annotations

import json
import sys
import time
import traceback
from pathlib import Path

from PySide6.QtCore import QTimer

from .. import __version__
from ..core import paths

# Tables that must contain data after the pages finish loading.
ROW_CHECKS: dict[str, list[str]] = {
    "processes": ["proc_table", "svc_table"],
    "autorun": ["table", "task_table"],
    "associations": ["table"],
    "network": ["hosts_table", "dns_table", "conn_table"],
}
# Widgets that must exist on pages without a row assertion.
WIDGET_CHECKS: dict[str, list[str]] = {
    "dashboard": ["card_cpu"],
    "autorun": ["tabs", "reg_tabs", "view"],
    "scanner": ["quick_btn", "full_btn", "stop_btn", "zip_chk", "file_btn", "table"],
    "filecheck": ["path_edit", "pick_file_btn", "pick_folder_btn", "check_btn", "stop_btn", "zip_chk",
                  "vt_btn", "vt_open_btn", "files_table", "report_view", "copy_btn", "save_btn"],
    "mbr": ["backup_table"],
    "tools": ["tp_table"],
    "settings": ["theme_combo", "font_combo", "size_combo", "font_preview", "window_combo", "window_hint",
                 "update_btn", "update_status_label", "update_open_btn", "update_releases_btn"],
}
WINDOW_CHECKS: list[str] = [
    "quick_nav_btn", "quick_nav_shortcut", "prev_page_shortcut", "next_page_shortcut",
]
TAB_PAGES = ("processes", "autorun", "network")
# Secondary tabs visited for each page before returning to the first one (autorun has 3 top-level tabs).
TAB_VISITS: dict[str, tuple[int, ...]] = {
    "processes": (1, 0),
    "autorun": (2, 1, 0),
    "network": (1, 0),
}


def run_self_test(app, window, report_path: Path) -> int:
    from .main_window import PAGES

    steps: list[tuple[str, str, int]] = []
    for pid in PAGES:
        steps.append(("nav", pid, 0))
        for tab_index in TAB_VISITS.get(pid, ()):
            steps.append(("tab", pid, tab_index))
    steps.append(("wait", "", 0))

    state: dict = {"i": 0, "errors": [], "done": False, "started": time.time()}

    def finish():
        if state["done"]:
            return
        state["done"] = True
        timer.stop()

        errors: list[str] = list(state["errors"])
        rows: dict[str, int] = {}
        for pid, attrs in ROW_CHECKS.items():
            page = window.pages.get(pid)
            for attr in attrs:
                table = getattr(page, attr, None) if page is not None else None
                if table is None:
                    errors.append(f"{pid}.{attr}: элемент не найден")
                    continue
                count = table.rowCount()
                rows[f"{pid}.{attr}"] = count
                if count <= 0:
                    errors.append(f"{pid}.{attr}: таблица пуста")
        for pid, attrs in WIDGET_CHECKS.items():
            page = window.pages.get(pid)
            if page is None:
                errors.append(f"{pid}: раздел не открыт")
                continue
            for attr in attrs:
                if not hasattr(page, attr):
                    errors.append(f"{pid}.{attr}: элемент не найден")
        for attr in WINDOW_CHECKS:
            if not hasattr(window, attr):
                errors.append(f"window.{attr}: элемент не найден")

        # Quick check must have really finished and produced a scope summary.
        quick_check: dict = {}
        checkup_page = window.pages.get("checkup")
        if checkup_page is None:
            errors.append("checkup: раздел не открыт")
        elif not getattr(checkup_page, "has_run", False):
            errors.append("checkup: проверка не завершилась")
        else:
            scope = getattr(checkup_page, "scope_label", None)
            scope_text = scope.text().strip() if scope is not None else ""
            stats = getattr(checkup_page, "last_stats", {}) or {}
            quick_check = {"scope": scope_text, "stats": stats}
            if not scope_text:
                errors.append("checkup: не сформирована сводка о проверенных объектах")
            for key in ("restriction_rules", "autoruns", "hosts", "services", "tasks"):
                if not stats.get(key):
                    errors.append(f"checkup: пустая статистика «{key}»")

        running: list[str] = []
        for pid, page in window.pages.items():
            if any(w.isRunning() for w in list(getattr(page, "_tx_workers", []))):
                running.append(pid)

        # Unexpected errors from the application log (MBR access denied without admin rights is expected).
        log_errors: list[str] = []
        log_file = paths.logs_dir() / "totalityx.log"
        if log_file.exists():
            lines = log_file.read_text(encoding="utf-8", errors="replace").splitlines()
            for i, line in enumerate(lines):
                if "[ERROR]" not in line:
                    continue
                chunk = "\n".join(lines[i: i + 14])
                if "PermissionError" in chunk and "mbr.py" in chunk:
                    continue
                log_errors.append(line)
        for line in log_errors:
            errors.append(f"лог: {line}")

        report = {
            "ok": not errors,
            "version": __version__,
            "frozen": bool(getattr(sys, "frozen", False)),
            "elapsed_sec": round(time.time() - state["started"], 1),
            "rows": rows,
            "quick_check": quick_check,
            "running_workers": running,
            "errors": errors,
        }
        try:
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception:  # noqa: BLE001
            traceback.print_exc()
        print(json.dumps(report, ensure_ascii=False))
        window.close()
        app.exit(0 if report["ok"] else 1)

    def step():
        if state["i"] >= len(steps):
            timer.stop()
            finish()
            return
        kind, pid, arg = steps[state["i"]]
        state["i"] += 1
        state["phase"] = (kind, pid)
        try:
            if kind == "nav":
                window.navigate(pid)
            elif kind == "tab":
                page = window.pages.get(pid)
                if page is not None and hasattr(page, "tabs"):
                    page.tabs.setCurrentIndex(arg)
            elif kind == "wait":
                timer.stop()
                QTimer.singleShot(4000, finish)
        except Exception as exc:  # noqa: BLE001
            state["errors"].append(f"{kind} {pid}: {exc}")
            traceback.print_exc()

    timer = QTimer()
    timer.setInterval(1200)
    timer.timeout.connect(step)
    timer.start()
    QTimer.singleShot(120000, finish)
    window.show()
    return app.exec()
