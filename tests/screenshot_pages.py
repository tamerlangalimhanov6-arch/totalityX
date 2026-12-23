"""Render pages headlessly and save PNG screenshots (dev/QA helper).

Usage:  python tests/screenshot_pages.py [output_dir] [page_id ...]
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

WANTED = ["dashboard", "processes", "autorun", "restrictions", "network", "cleanup", "mbr", "tools", "settings", "checkup", "scanner", "filecheck", "journal", "antiban", "associations"]


def main() -> int:
    # Uses the native Windows platform by default (real fonts); set QT_QPA_PLATFORM=offscreen for headless runs.
    os.environ["TOTALITYX_DATA_DIR"] = tempfile.mkdtemp(prefix="totalityx_shots_")
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(tempfile.gettempdir()) / "totalityx_shots"
    out.mkdir(parents=True, exist_ok=True)
    pages = sys.argv[2:] or WANTED

    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication

    from totalityx.core import config
    from totalityx.ui.main_window import MainWindow
    from totalityx.ui.theme import apply_theme

    app = QApplication(sys.argv)
    cfg = config.load_config()
    apply_theme(app, cfg.get("accent", "violet"), cfg.get("font_family"), cfg.get("font_size"), cfg.get("theme"))
    win = MainWindow(cfg)
    win.resize(1400, 900)
    win.show()

    state = {"i": -1}

    def step():
        i = state["i"]
        if i >= 0:
            pid = pages[i]
            pm = win.grab()
            target = out / f"{i + 1:02d}_{pid}.png"
            pm.save(str(target))
            print("saved", target, pm.width(), "x", pm.height())
        state["i"] += 1
        if state["i"] >= len(pages):
            timer.stop()
            win.close()
            app.quit()
            return
        win.navigate(pages[state["i"]])

    timer = QTimer()
    timer.setInterval(2200)
    timer.timeout.connect(step)
    timer.start()
    QTimer.singleShot(600, step)
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
