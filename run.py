"""Entry point for totalityX.

Usage:
    python run.py
    totalityX.exe --self-test [report.json]   # automated UI self-check (see totalityx/ui/selftest.py)
"""
from __future__ import annotations

import ctypes
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main() -> int:
    if sys.platform != "win32":
        print("totalityX работает только в Windows.")
        return 1
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("totalityX.app")
    except Exception:
        pass

    from PySide6.QtCore import Qt
    from PySide6.QtGui import QGuiApplication
    from PySide6.QtWidgets import QApplication

    from totalityx import __version__
    from totalityx.core import config
    from totalityx.ui.main_window import MainWindow
    from totalityx.ui.theme import apply_theme

    # Optional built-in self-test: `--self-test [report.json]`.
    args = sys.argv[1:]
    selftest_report: Path | None = None
    if "--self-test" in args:
        idx = args.index("--self-test")
        report_arg = args[idx + 1] if idx + 1 < len(args) and not args[idx + 1].startswith("--") else ""
        selftest_report = Path(report_arg) if report_arg else Path(tempfile.gettempdir()) / "totalityx_selftest.json"
        sys.argv = [sys.argv[0]]

    # Qt 6 scales the interface automatically on 125–200% Windows displays; fractional factors
    # are passed through unchanged (no rounding to 100/200%) so text and layout stay crisp.
    QGuiApplication.setHighDpiScaleFactorRoundingPolicy(Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    app = QApplication(sys.argv)
    app.setApplicationName("totalityX")
    app.setApplicationDisplayName("totalityX")
    app.setOrganizationName("totalityX")
    app.setApplicationVersion(__version__)

    cfg = config.load_config()
    apply_theme(app, cfg.get("accent", "violet"), cfg.get("font_family"), cfg.get("font_size"), cfg.get("theme"))
    from totalityx.ui.widgets import make_app_icon

    app.setWindowIcon(make_app_icon())

    window = MainWindow(cfg)
    if selftest_report is not None:
        from totalityx.ui.selftest import run_self_test

        return run_self_test(app, window, selftest_report)
    window.show_with_mode()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
