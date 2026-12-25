"""Headless UI smoke test: opens every page and waits for background tasks.

Run:  set QT_QPA_PLATFORM=offscreen && python tests/smoke_ui.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

CHECKS = {
    "dashboard": [("card_cpu", None)],
    "processes": [("proc_table", "rows"), ("svc_table", "rows")],
    "autorun": [("table", "rows"), ("task_table", "rows"), ("tabs", None), ("reg_tabs", None), ("view", None)],
    "associations": [("table", "rows")],
    "network": [("hosts_table", "rows"), ("dns_table", "rows"), ("conn_table", "rows")],
    "scanner": [("quick_btn", None), ("full_btn", None), ("stop_btn", None), ("zip_chk", None), ("file_btn", None),
                ("table", None)],
    "filecheck": [("path_edit", None), ("pick_file_btn", None), ("pick_folder_btn", None), ("check_btn", None),
                  ("stop_btn", None), ("zip_chk", None), ("vt_btn", None), ("vt_open_btn", None),
                  ("files_table", None), ("report_view", None), ("copy_btn", None), ("save_btn", None)],
    "mbr": [("backup_table", None)],
    "tools": [("tp_table", None)],
    "settings": [("theme_combo", None), ("font_combo", None), ("size_combo", None), ("font_preview", None),
                 ("window_combo", None), ("window_hint", None), ("update_btn", None),
                 ("update_status_label", None), ("update_open_btn", None), ("update_releases_btn", None)],
}


def main() -> int:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    data_dir = tempfile.mkdtemp(prefix="totalityx_smoke_")
    os.environ["TOTALITYX_DATA_DIR"] = data_dir
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication

    from totalityx.core import config
    from totalityx.ui.main_window import PAGES, MainWindow
    from totalityx.ui.theme import apply_theme

    app = QApplication(sys.argv)
    cfg = config.load_config()
    apply_theme(app, cfg.get("accent", "violet"), cfg.get("font_family"), cfg.get("font_size"), cfg.get("theme"))
    win = MainWindow(cfg)
    win.show()

    ids = list(PAGES.keys())
    tab_visits = {
        "processes": ("1", "0"),
        "autorun": ("2", "1", "0"),  # tasks, startup folders, registry
        "network": ("1", "0"),
    }
    steps: list[tuple[str, str, str | None]] = []
    for pid in ids:
        steps.append(("nav", pid, None))
        for tab_index in tab_visits.get(pid, ()):
            steps.append(("tab", pid, tab_index))
    steps.append(("wait", "", None))
    state = {"i": 0, "errors": [], "phase": None}

    def row_count(page, attr):
        t = getattr(page, attr, None)
        return t.rowCount() if t is not None else -1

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
                win.navigate(pid)
                page = win.pages.get(pid)
                print(f"[nav] {pid}: {type(page).__name__}")
            elif kind == "tab":
                page = win.pages.get(pid)
                if page is not None and hasattr(page, "tabs"):
                    page.tabs.setCurrentIndex(int(arg))
                    print(f"[tab] {pid} -> {arg}")
            elif kind == "wait":
                timer.stop()
                QTimer.singleShot(2500, finish)
        except Exception:
            state["errors"].append(pid)
            traceback.print_exc()

    def finish():
        for pid, checks in CHECKS.items():
            page = win.pages.get(pid)
            if page is None:
                print(f"[fail] {pid}: page was not created")
                state["errors"].append(pid)
                continue
            for attr, what in checks:
                if not hasattr(page, attr):
                    print(f"[fail] {pid}.{attr}: missing")
                    state["errors"].append(pid)
                    continue
                if what == "rows":
                    n = row_count(page, attr)
                    print(f"[check] {pid}.{attr}: rows={n}")
                    if n <= 0:
                        state["errors"].append(f"{pid}.{attr}")
        for wid, page in win.pages.items():
            workers = list(getattr(page, "_tx_workers", []))
            for w in workers:
                print(f"[warn] {wid}: worker still running ({w.isRunning()})")
        log_path = Path(data_dir) / "logs" / "totalityx.log"
        if log_path.exists():
            errors = [ln for ln in log_path.read_text(encoding="utf-8", errors="replace").splitlines()
                      if "[ERROR]" in ln or "Traceback" in ln]
            if errors:
                print("[log errors]")
                for ln in errors[:20]:
                    print("   ", ln[:220])
        print("SMOKE RESULT:", "FAIL" if state["errors"] else "OK", state["errors"])
        win.close()
        app.quit()

    timer = QTimer()
    timer.setInterval(1200)
    timer.timeout.connect(step)
    timer.start()
    QTimer.singleShot(90000, finish)
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
